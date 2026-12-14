use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use app::services::exclusions::evaluate_exclusions;
use app::services::ip_intel_client::parse_ip_intel_record;
use app::services::triage::TriageEngine;
use app::services::triage::models::{
    ExclusionRule, MAX_ALERTS_PER_CASE, format_ms_iso, now_ms, parse_iso_ms,
};
use app::testing::create_with_data_dir;
use laravel::axum::{
    Json as AxumJson, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

static TRIAGE_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TRIAGE_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "providence-rust-trg-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Default)]
struct MockWazuhState {
    hits: Arc<Mutex<Vec<Value>>>,
    cluster_health_status: Arc<AtomicUsize>,
    count_status: Arc<AtomicUsize>,
    search_requests: Arc<Mutex<Vec<Value>>>,
}

impl MockWazuhState {
    fn new() -> Self {
        Self {
            hits: Arc::new(Mutex::new(Vec::new())),
            cluster_health_status: Arc::new(AtomicUsize::new(200)),
            count_status: Arc::new(AtomicUsize::new(200)),
            search_requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    async fn set_hits(&self, hits: Vec<Value>) {
        *self.hits.lock().await = hits;
    }
}

#[derive(Clone, Debug)]
enum OllamaBehavior {
    Normal,
    Down,
    Transient503ThenOk { remaining_fails: usize },
    PoisonCandidateFail { pattern: String },
    StrictSchemaTruncatedThenJson,
    TruncatedSalvage,
    DelayNormal { delay_ms: u64 },
    OkOnceThenVmCrash { remaining_ok: usize },
}

#[derive(Clone)]
struct MockOllamaState {
    behavior: Arc<Mutex<OllamaBehavior>>,
    requests: Arc<Mutex<Vec<Value>>>,
    embed_requests: Arc<Mutex<Vec<Value>>>,
    tags_status: Arc<AtomicUsize>,
    models: Arc<Mutex<Vec<String>>>,
    custom_exclusion_rules: Arc<Mutex<Option<Vec<Value>>>>,
}

impl MockOllamaState {
    fn new() -> Self {
        Self {
            behavior: Arc::new(Mutex::new(OllamaBehavior::Normal)),
            requests: Arc::new(Mutex::new(Vec::new())),
            embed_requests: Arc::new(Mutex::new(Vec::new())),
            tags_status: Arc::new(AtomicUsize::new(200)),
            models: Arc::new(Mutex::new(vec![
                "hf.co/Triago/NVIDIA-Nemotron-Nano-12B-v2-Q8_0-GGUF:Q8_0".to_owned(),
                "qwen2.5:7b".to_owned(),
            ])),
            custom_exclusion_rules: Arc::new(Mutex::new(None)),
        }
    }

    async fn set_behavior(&self, b: OllamaBehavior) {
        *self.behavior.lock().await = b;
    }
}

fn filter_wazuh_hits(hits: &[Value], query_body: &Value) -> Vec<Value> {
    let mut gte_ms: Option<i64> = None;
    let mut gt_ms: Option<i64> = None;
    let mut lte_ms: Option<i64> = None;
    let mut min_lvl: Option<i64> = None;
    let mut max_lvl: Option<i64> = None;
    let mut id_filter: Option<HashSet<String>> = None;

    if let Some(filters) = query_body
        .get("query")
        .and_then(|q| q.get("bool"))
        .and_then(|b| b.get("filter"))
        .and_then(Value::as_array)
    {
        for f in filters {
            if let Some(ts) = f.get("range").and_then(|r| r.get("@timestamp")) {
                if let Some(s) = ts.get("gte").and_then(Value::as_str) {
                    gte_ms = parse_iso_ms(s);
                }
                if let Some(s) = ts.get("gt").and_then(Value::as_str) {
                    gt_ms = parse_iso_ms(s);
                }
                if let Some(s) = ts.get("lte").and_then(Value::as_str) {
                    lte_ms = parse_iso_ms(s);
                }
            }
            if let Some(rl) = f.get("range").and_then(|r| r.get("rule.level")) {
                min_lvl = rl.get("gte").and_then(Value::as_i64);
                max_lvl = rl.get("lte").and_then(Value::as_i64);
            }
        }
    }

    if let Some(shoulds) = query_body
        .get("query")
        .and_then(|q| q.get("bool"))
        .and_then(|b| b.get("should"))
        .and_then(Value::as_array)
    {
        let mut set = HashSet::new();
        for s in shoulds {
            if let Some(vals) = s
                .get("ids")
                .and_then(|i| i.get("values"))
                .and_then(Value::as_array)
            {
                for v in vals {
                    if let Some(id) = v.as_str() {
                        set.insert(id.to_owned());
                    }
                }
            }
        }
        if !set.is_empty() {
            id_filter = Some(set);
        }
    }

    let mut matched: Vec<Value> = hits
        .iter()
        .filter(|h| {
            let hid = h.get("_id").and_then(Value::as_str).unwrap_or("");
            if let Some(ref ids) = id_filter
                && !ids.contains(hid)
            {
                return false;
            }
            let src = h.get("_source").unwrap_or(h);
            if let Some(ts_str) = src.get("@timestamp").and_then(Value::as_str)
                && let Some(ts_ms) = parse_iso_ms(ts_str)
            {
                if let Some(g) = gte_ms
                    && ts_ms < g
                {
                    return false;
                }
                if let Some(g) = gt_ms
                    && ts_ms <= g
                {
                    return false;
                }
                if let Some(l) = lte_ms
                    && ts_ms > l
                {
                    return false;
                }
            }
            let lvl = src
                .get("rule")
                .and_then(|r| r.get("level"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if let Some(mn) = min_lvl
                && lvl < mn
            {
                return false;
            }
            if let Some(mx) = max_lvl
                && lvl > mx
            {
                return false;
            }
            true
        })
        .cloned()
        .collect();

    let asc = query_body
        .get("sort")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|o| o.get("@timestamp"))
        .and_then(|t| t.get("order"))
        .and_then(Value::as_str)
        == Some("asc");

    matched.sort_by(|a, b| {
        let ta = a
            .pointer("/_source/@timestamp")
            .and_then(Value::as_str)
            .and_then(parse_iso_ms)
            .unwrap_or(0);
        let tb = b
            .pointer("/_source/@timestamp")
            .and_then(Value::as_str)
            .and_then(parse_iso_ms)
            .unwrap_or(0);
        let ida = a.get("_id").and_then(Value::as_str).unwrap_or("");
        let idb = b.get("_id").and_then(Value::as_str).unwrap_or("");
        if asc {
            ta.cmp(&tb).then_with(|| ida.cmp(idb))
        } else {
            tb.cmp(&ta).then_with(|| idb.cmp(ida))
        }
    });
    matched
}

async fn start_mock_wazuh() -> (String, MockWazuhState) {
    let state = MockWazuhState::new();
    let app = Router::new()
        .route(
            "/_cluster/health",
            get(|State(st): State<MockWazuhState>| async move {
                let code = st.cluster_health_status.load(Ordering::Relaxed);
                if code != 200 {
                    return (
                        StatusCode::from_u16(code as u16).unwrap_or(StatusCode::FORBIDDEN),
                        AxumJson(json!({ "error": "forbidden" })),
                    );
                }
                (
                    StatusCode::OK,
                    AxumJson(json!({
                        "cluster_name": "mock-wazuh-cluster",
                        "status": "green"
                    })),
                )
            }),
        )
        .route(
            "/{index}/_count",
            post(
                |State(st): State<MockWazuhState>, body: AxumJson<Value>| async move {
                    let code = st.count_status.load(Ordering::Relaxed);
                    if code != 200 {
                        return (
                            StatusCode::from_u16(code as u16).unwrap_or(StatusCode::FORBIDDEN),
                            AxumJson(json!({ "error": "count forbidden" })),
                        );
                    }
                    let hits = st.hits.lock().await;
                    let matched = filter_wazuh_hits(&hits, &body.0);
                    (StatusCode::OK, AxumJson(json!({ "count": matched.len() })))
                },
            ),
        )
        .route(
            "/{index}/_search",
            post(
                |State(st): State<MockWazuhState>, body: AxumJson<Value>| async move {
                    st.search_requests.lock().await.push(body.0.clone());
                    let hits = st.hits.lock().await;
                    let st_matched = filter_wazuh_hits(&hits, &body.0);
                    let total = st_matched.len();
                    let asc = body
                        .0
                        .get("sort")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(|o| o.get("@timestamp"))
                        .and_then(|t| t.get("order"))
                        .and_then(Value::as_str)
                        == Some("asc");
                    let search_after = body.0.get("search_after").and_then(Value::as_array).cloned();
                    let filtered_cursor = st_matched.into_iter().filter(|h| {
                        let Some(ref sa) = search_after else {
                            return true;
                        };
                        let sa_ts = sa.first().and_then(Value::as_i64).unwrap_or(0);
                        let sa_id = sa.get(1).and_then(Value::as_str).unwrap_or("");
                        let h_ts = h
                            .pointer("/_source/@timestamp")
                            .and_then(Value::as_str)
                            .and_then(parse_iso_ms)
                            .unwrap_or(0);
                        let h_id = h.get("_id").and_then(Value::as_str).unwrap_or("");
                        if asc {
                            (h_ts, h_id) > (sa_ts, sa_id)
                        } else {
                            (h_ts, h_id) < (sa_ts, sa_id)
                        }
                    });
                    let size = body.0.get("size").and_then(Value::as_u64).unwrap_or(500) as usize;
                    let sliced: Vec<Value> = filtered_cursor
                        .take(size)
                        .map(|mut h| {
                            let h_ts = h
                                .pointer("/_source/@timestamp")
                                .and_then(Value::as_str)
                                .and_then(parse_iso_ms)
                                .unwrap_or(0);
                            let h_id = h
                                .get("_id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            if let Some(obj) = h.as_object_mut() {
                                obj.insert("sort".into(), json!([h_ts, h_id]));
                            }
                            h
                        })
                        .collect();
                    (
                        StatusCode::OK,
                        AxumJson(json!({
                            "hits": {
                                "total": { "value": total, "relation": "eq" },
                                "hits": sliced
                            }
                        })),
                    )
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

fn classify_candidate_mock(cand: &Value) -> Value {
    let cid = cand
        .get("candidate_id")
        .and_then(Value::as_str)
        .unwrap_or("cand_0")
        .to_owned();
    let tenant = cand
        .get("tenant")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let rule_id = cand
        .get("rule_id")
        .and_then(Value::as_str)
        .unwrap_or("0");
    let path = cand
        .get("normalized_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    let samples_str = cand
        .get("samples")
        .map(Value::to_string)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let hay = format!("{path} {samples_str}").to_ascii_lowercase();

    let (verdict, suffix, title, reasoning) = if hay.contains(".env")
        || hay.contains(".git")
        || hay.contains("sqlmap")
        || hay.contains("l9scan")
        || hay.contains("wp-login")
        || hay.contains("union select")
    {
        (
            "TRUE_POSITIVE",
            "attack",
            format!("Serangan Aktif Terdeteksi pada {tenant} ({rule_id})"),
            "Indikasi kuat eksploitasi / scanning path sensitif.".to_owned(),
        )
    } else if hay.contains("/apps/form") || hay.contains("typo-legit") {
        (
            "FALSE_POSITIVE",
            "legit",
            format!("Trafik Aplikasi Normal ({tenant})"),
            "Aktivitas user normal pada endpoint valid.".to_owned(),
        )
    } else {
        (
            "NEEDS_REVIEW",
            "anomaly",
            format!("Anomali Perlu Verifikasi ({tenant} / {rule_id})"),
            "Aktivitas anomali yang memerlukan verifikasi analis.".to_owned(),
        )
    };

    json!({
        "candidate_id": cid,
        "verdict": verdict,
        "group_key": format!("{tenant}-{rule_id}-{suffix}"),
        "incident_title": title,
        "ai_reasoning": reasoning
    })
}

async fn start_mock_ollama() -> (String, MockOllamaState) {
    let state = MockOllamaState::new();
    let app = Router::new()
        .route(
            "/api/tags",
            get(|State(st): State<MockOllamaState>| async move {
                let code = st.tags_status.load(Ordering::Relaxed);
                if code != 200 {
                    return (
                        StatusCode::from_u16(code as u16)
                            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                        AxumJson(json!({ "error": "ollama down" })),
                    );
                }
                let models: Vec<Value> = st
                    .models
                    .lock()
                    .await
                    .iter()
                    .map(|m| json!({ "name": m }))
                    .collect();
                (StatusCode::OK, AxumJson(json!({ "models": models })))
            }),
        )
        .route(
            "/api/chat",
            post(
                |State(st): State<MockOllamaState>, body: AxumJson<Value>| async move {
                    st.requests.lock().await.push(body.0.clone());

                    let user_msg = body
                        .0
                        .get("messages")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.iter().find(|m| m.get("role").and_then(Value::as_str) == Some("user")))
                        .and_then(|m| m.get("content"))
                        .and_then(Value::as_str)
                        .unwrap_or("");

                    // Detect exclusion suggestion prompt
                    if user_msg.contains("RULE EXCLUSION")
                        || body
                            .0
                            .pointer("/format/properties/rules")
                            .is_some()
                    {
                        let custom_rules = st.custom_exclusion_rules.lock().await.clone();
                        let rules = custom_rules.unwrap_or_else(|| {
                            vec![json!({
                                "target": "path",
                                "mode": "wildcard",
                                "pattern": "/apps/*/heartbeat",
                                "ruleIds": ["31101"],
                                "httpStatuses": ["404"],
                                "srcIps": [],
                                "userAgent": "",
                                "referer": "",
                                "note": "AI Suggested heartbeat rule"
                            })]
                        });
                        let content = json!({
                            "reasoning": "Saran AI berbasis pola noise path dan user-agent berulang.",
                            "rules": rules,
                        })
                        .to_string();
                        return (
                            StatusCode::OK,
                            AxumJson(json!({ "message": { "role": "assistant", "content": content } })),
                        );
                    }

                    // Extract candidates JSON from user prompt
                    let candidates: Vec<Value> = user_msg
                        .lines()
                        .find(|l| l.trim_start().starts_with('['))
                        .and_then(|l| serde_json::from_str::<Vec<Value>>(l.trim()).ok())
                        .unwrap_or_default();

                    let behavior = { st.behavior.lock().await.clone() };
                    match behavior {
                        OllamaBehavior::Down => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            AxumJson(json!({ "error": "Service unavailable" })),
                        ),
                        OllamaBehavior::Transient503ThenOk { remaining_fails } => {
                            if remaining_fails > 0 {
                                *st.behavior.lock().await = OllamaBehavior::Transient503ThenOk {
                                    remaining_fails: remaining_fails - 1,
                                };
                                return (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    AxumJson(json!({ "error": "temporary overload 503" })),
                                );
                            }
                            let results: Vec<Value> =
                                candidates.iter().map(classify_candidate_mock).collect();
                            let content = json!({ "results": results }).to_string();
                            (
                                StatusCode::OK,
                                AxumJson(json!({ "message": { "role": "assistant", "content": content } })),
                            )
                        }
                        OllamaBehavior::PoisonCandidateFail { pattern } => {
                            let has_poison = candidates
                                .iter()
                                .any(|c| c.to_string().to_ascii_lowercase().contains(&pattern.to_ascii_lowercase()));
                            if has_poison {
                                return (
                                    StatusCode::BAD_GATEWAY,
                                    AxumJson(json!({ "error": "poison candidate rejected" })),
                                );
                            }
                            let results: Vec<Value> =
                                candidates.iter().map(classify_candidate_mock).collect();
                            let content = json!({ "results": results }).to_string();
                            (
                                StatusCode::OK,
                                AxumJson(json!({ "message": { "role": "assistant", "content": content } })),
                            )
                        }
                        OllamaBehavior::StrictSchemaTruncatedThenJson => {
                            if body.0.get("format").is_some_and(Value::is_object) {
                                return (
                                    StatusCode::OK,
                                    AxumJson(json!({
                                        "message": {
                                            "role": "assistant",
                                            "content": "{\"results\": [{\"candidate_id\": \"broken"
                                        }
                                    })),
                                );
                            }
                            let results: Vec<Value> =
                                candidates.iter().map(classify_candidate_mock).collect();
                            let content = json!({ "results": results }).to_string();
                            (
                                StatusCode::OK,
                                AxumJson(json!({ "message": { "role": "assistant", "content": content } })),
                            )
                        }
                        OllamaBehavior::TruncatedSalvage => {
                            let results: Vec<Value> =
                                candidates.iter().map(classify_candidate_mock).collect();
                            let mut content = json!({ "results": results }).to_string();
                            // Append trailing truncated item so full JSON parse fails and salvage recovers valid items
                            content.truncate(content.len().saturating_sub(2));
                            content.push_str(", {\"candidate_id\": \"incomplete\"");
                            (
                                StatusCode::OK,
                                AxumJson(json!({ "message": { "role": "assistant", "content": content } })),
                            )
                        }
                        OllamaBehavior::DelayNormal { delay_ms } => {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            let results: Vec<Value> =
                                candidates.iter().map(classify_candidate_mock).collect();
                            let content = json!({ "results": results }).to_string();
                            (
                                StatusCode::OK,
                                AxumJson(json!({ "message": { "role": "assistant", "content": content } })),
                            )
                        }
                        OllamaBehavior::OkOnceThenVmCrash { remaining_ok } => {
                            if remaining_ok > 0 {
                                *st.behavior.lock().await = OllamaBehavior::OkOnceThenVmCrash {
                                    remaining_ok: remaining_ok - 1,
                                };
                                let results: Vec<Value> =
                                    candidates.iter().map(classify_candidate_mock).collect();
                                let content = json!({ "results": results }).to_string();
                                return (
                                    StatusCode::OK,
                                    AxumJson(json!({ "message": { "role": "assistant", "content": content } })),
                                );
                            }
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                AxumJson(json!({
                                    "error": "model runner process has terminated: CUDA out of memory"
                                })),
                            )
                        }
                        OllamaBehavior::Normal => {
                            let results: Vec<Value> =
                                candidates.iter().map(classify_candidate_mock).collect();
                            let content = json!({ "results": results }).to_string();
                                (
                                StatusCode::OK,
                                AxumJson(json!({ "message": { "role": "assistant", "content": content } })),
                            )
                        }
                    }
                },
            ),
        )
        .route(
            "/api/embed",
            post(|State(st): State<MockOllamaState>, AxumJson(body): AxumJson<Value>| async move {
                st.embed_requests.lock().await.push(body.clone());
                let inputs: Vec<String> = match body.get("input") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect(),
                    Some(Value::String(s)) => vec![s.clone()],
                    _ => Vec::new(),
                };
                let embeddings: Vec<Vec<f32>> = inputs
                    .iter()
                    .map(|txt| {
                        let low = txt.to_ascii_lowercase();
                        if low.contains("distinct_topic_b") {
                            vec![0.0, 1.0, 0.0]
                        } else {
                            vec![1.0, 0.0, 0.0]
                        }
                    })
                    .collect();
                (StatusCode::OK, AxumJson(json!({ "embeddings": embeddings })))
            }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

#[allow(clippy::too_many_arguments)]
fn make_hit(
    id: &str,
    ts_iso: &str,
    tenant_label: Option<&str>,
    agent_name: &str,
    rule_id: &str,
    rule_level: i64,
    rule_desc: &str,
    url_path: &str,
    src_ip: &str,
    http_status: &str,
    user_agent: &str,
    full_log: &str,
) -> Value {
    let mut agent = json!({ "id": "001", "name": agent_name });
    if let Some(tl) = tenant_label {
        agent.as_object_mut().unwrap().insert(
            "labels".into(),
            json!({ "tenant": tl, "group": tl }),
        );
    }
    json!({
        "_id": id,
        "_source": {
            "@timestamp": ts_iso,
            "id": id,
            "agent": agent,
            "rule": {
                "id": rule_id,
                "level": rule_level,
                "description": rule_desc
            },
            "data": {
                "srcip": src_ip,
                "url": url_path,
                "status": http_status,
                "http_user_agent": user_agent
            },
            "full_log": full_log
        }
    })
}

async fn configure_app_mocks(app: &Application, wazuh_url: &str, ollama_url: &str) {
    app.post("/api/triage/config")
        .json(json!({
            "wazuh": {
                "url": wazuh_url,
                "indexPattern": "wazuh-alerts-*",
                "username": "readonly",
                "password": "supersecretpassword",
                "allowSelfSigned": true,
                "severityPreset": "medium_critical",
                "pollIntervalMin": 3,
                "tenantMapping": {
                    "*petra*": "petra",
                    "*wicida*": "wicida"
                }
            },
            "ollama": {
                "baseUrl": ollama_url,
                "model": "hf.co/Triago/NVIDIA-Nemotron-Nano-12B-v2-Q8_0-GGUF:Q8_0",
                "microBatchSize": 8,
                "timeoutSec": 30,
                "useJsonSchema": true
            }
        }))
        .await
        .assert_ok();
}

#[laravel::test]
async fn scenario_01_02_credential_protection_persistence_and_connections() {
    let dir = TempDirGuard::new("s01_02");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, _ollama) = start_mock_ollama().await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    // 1. Credential protection & persistence across recreate
    let cfg_res = app.get("/api/triage/config").await;
    cfg_res.assert_ok();
    let cfg_json = cfg_res.json();
    assert_eq!(cfg_json["config"]["wazuh"]["hasPassword"], true);
    assert!(cfg_json["config"]["wazuh"].get("password").is_none());

    let app_reloaded = create_with_data_dir(&dir.path, &[]);
    let cfg_reloaded = app_reloaded.get("/api/triage/config").await.json();
    assert_eq!(cfg_reloaded["config"]["wazuh"]["url"], wazuh_url);
    assert_eq!(cfg_reloaded["config"]["wazuh"]["hasPassword"], true);

    // 2. Test Wazuh & Ollama connections, including 403 read-only fallback
    wazuh.cluster_health_status.store(403, Ordering::Relaxed);
    wazuh.count_status.store(403, Ordering::Relaxed);
    app.post("/api/triage/test-wazuh")
        .json(json!({}))
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true, "status": "read-only" }));

    wazuh.cluster_health_status.store(200, Ordering::Relaxed);
    wazuh.count_status.store(200, Ordering::Relaxed);
    app.post("/api/triage/test-wazuh")
        .json(json!({}))
        .await
        .assert_ok()
        .assert_json(json!({
            "ok": true,
            "clusterName": "mock-wazuh-cluster",
            "status": "green"
        }));

    app.post("/api/triage/test-ollama")
        .json(json!({}))
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true, "modelAvailable": true }));
}

#[laravel::test]
async fn scenario_03_04_05_exclusions_tenant_isolation_raw_immutability_and_live_feed() {
    let dir = TempDirGuard::new("s03_05");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    // 3. Unit test exclusion rule modes: contains, starts_with, regex, wildcard
    let raw_sample = json!({
        "rule": { "id": "31101" },
        "data": { "url": "/api/v1/siakad/mhs/profile?id=12", "status": "404", "srcip": "10.1.2.3", "http_user_agent": "HealthCheckBot/1.0" },
        "full_log": "GET /api/v1/siakad/mhs/profile?id=12 HTTP/1.1 404"
    });
    let mk_rule = |target: &str, mode: &str, pattern: &str| ExclusionRule {
        id: "r1".into(),
        tenant: "petra".into(),
        target: target.into(),
        mode: mode.into(),
        pattern: pattern.into(),
        rule_ids: vec![],
        http_statuses: vec![],
        src_ips: vec![],
        user_agent: String::new(),
        referer: String::new(),
        enabled: true,
        source: "manual".into(),
        created_at: None,
        note: String::new(),
    };
    assert!(evaluate_exclusions(&raw_sample, &[mk_rule("path", "contains", "siakad/mhs")], "petra").excluded);
    assert!(evaluate_exclusions(&raw_sample, &[mk_rule("path", "starts_with", "/api/v1/")], "petra").excluded);
    assert!(evaluate_exclusions(&raw_sample, &[mk_rule("path", "regex", r"^/api/v\d+/siakad/.*")], "petra").excluded);
    assert!(evaluate_exclusions(&raw_sample, &[mk_rule("path", "wildcard", "/api/v1/*/mhs/*")], "petra").excluded);
    assert!(!evaluate_exclusions(&raw_sample, &[mk_rule("path", "contains", "siakad/mhs")], "wicida").excluded);

    // 4. Realistic Wazuh hits: multi-tenant, default exclusion (/login.php), attack, legit
    let now_val = now_ms();
    let t1 = format_ms_iso(now_val - 60_000);
    let t2 = format_ms_iso(now_val - 50_000);
    let t3 = format_ms_iso(now_val - 40_000);
    let t4 = format_ms_iso(now_val - 30_000);

    let hits = vec![
        make_hit("al-petra-atk", &t1, None, "web-petra-01", "31106", 12, "SQLi attempt", "/search?q=1+union+select", "45.1.1.1", "403", "sqlmap/1.7", "sqlmap payload /.env"),
        make_hit("al-petra-fp", &t2, None, "web-petra-02", "31101", 8, "Web 404", "/apps/form/submit", "10.0.0.5", "404", "Mozilla/5.0", "GET /apps/form/submit"),
        make_hit("al-petra-ex", &t3, None, "web-petra-01", "31101", 7, "Login noise", "/login.php", "10.0.0.6", "200", "Mozilla/5.0", "GET /login.php"),
        make_hit("al-wicida-atk", &t4, Some("wicida"), "srv-wicida", "31104", 13, "Env probe", "/.env", "45.2.2.2", "404", "l9scan/1.0", "GET /.env"),
    ];
    wazuh.set_hits(hits).await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    let poll = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll.assert_ok();
    let p_json = poll.json();
    assert_eq!(p_json["fetchedCount"], 4);
    assert_eq!(p_json["excludedCount"], 1);
    assert_eq!(p_json["analyzedCount"], 3);

    // Tenant isolation: every Ollama chat call must only contain 1 tenant
    let o_reqs = ollama.requests.lock().await;
    assert!(o_reqs.len() >= 2);
    for req in o_reqs.iter() {
        let user_msg = req["messages"][1]["content"].as_str().unwrap_or("");
        assert!(!(user_msg.contains("\"tenant\":\"petra\"") && user_msg.contains("\"tenant\":\"wicida\"")));
    }
    drop(o_reqs);

    // raw_wazuh_alert immutability & verdict mapping
    let q_res = app.get("/api/triage/queue").await.json();
    let groups = q_res["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 3);
    assert!(groups.iter().any(|g| g["tenant_mapped"] == "petra" && g["verdict"] == "TRUE_POSITIVE"));
    assert!(groups.iter().any(|g| g["tenant_mapped"] == "petra" && g["verdict"] == "FALSE_POSITIVE"));
    assert!(groups.iter().any(|g| g["tenant_mapped"] == "wicida" && g["verdict"] == "TRUE_POSITIVE"));
    for g in groups {
        for al in g["alerts"].as_array().unwrap() {
            assert!(al["raw_wazuh_alert"]["rule"]["id"].is_string());
        }
    }

    // 5. Realtime Live Feed 1:1 Parity & Status Annotation
    let live = app.get("/api/triage/live?range=1h").await;
    live.assert_ok();
    let l_json = live.json();
    assert_eq!(l_json["rawCount"], 4);
    assert_eq!(l_json["displayedCount"], 4);
    assert_eq!(l_json["parityMatch"], true);
    let items = l_json["items"].as_array().unwrap();
    assert!(items.iter().any(|i| i["alert_id"] == "al-petra-atk" && i["status_code"] == "triaged_tp"));
    assert!(items.iter().any(|i| i["alert_id"] == "al-petra-fp" && i["status_code"] == "triaged_fp"));
    assert!(items.iter().any(|i| i["alert_id"] == "al-petra-ex" && i["status_code"] == "excluded"));
}

#[laravel::test]
async fn scenario_06_07_08_merge_promote_chunking_history_and_ollama_down_dedup() {
    let dir = TempDirGuard::new("s06_08");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let now_val = now_ms();
    let hits = vec![
        make_hit("m-1", &format_ms_iso(now_val - 40_000), Some("petra"), "web-p1", "31106", 12, "Attack 1", "/.env", "1.1.1.1", "404", "curl", "/.env"),
        make_hit("m-2", &format_ms_iso(now_val - 30_000), Some("petra"), "web-p2", "31107", 10, "Anomaly 2", "/admin/probe", "1.1.1.2", "403", "curl", "/admin/probe"),
        make_hit("m-3", &format_ms_iso(now_val - 20_000), Some("wicida"), "web-w1", "31106", 12, "Attack W", "/.git/config", "2.2.2.2", "404", "curl", "/.git/config"),
    ];
    wazuh.set_hits(hits).await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;
    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now" }))
        .await
        .assert_ok();

    let groups = app.get("/api/triage/queue").await.json()["groups"]
        .as_array()
        .unwrap()
        .clone();
    let petra_ids: Vec<String> = groups
        .iter()
        .filter(|g| g["tenant_mapped"] == "petra")
        .map(|g| g["group_id"].as_str().unwrap().to_owned())
        .collect();
    let wicida_id = groups
        .iter()
        .find(|g| g["tenant_mapped"] == "wicida")
        .unwrap()["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(petra_ids.len(), 2);

    // 6. Cross-tenant merge rejected (400), same-tenant allowed (200)
    app.post("/api/triage/merge")
        .json(json!({ "groupIds": [petra_ids[0].clone(), wicida_id.clone()] }))
        .await
        .assert_bad_request();

    let merge_ok = app
        .post("/api/triage/merge")
        .json(json!({ "groupIds": petra_ids }))
        .await;
    merge_ok.assert_ok();
    let merged_id = merge_ok.json()["group"]["group_id"].as_str().unwrap().to_owned();
    assert_eq!(merge_ok.json()["group"]["alert_count"], 2);

    // 7. Promote chunking > MAX_ALERTS_PER_CASE (1050 alerts -> [1000, 50])
    assert_eq!(MAX_ALERTS_PER_CASE, 1000);
    let raw_bulk: Vec<Value> = (0..1050)
        .map(|i| json!({
            "id": format!("bulk-{i}"),
            "@timestamp": format_ms_iso(now_val),
            "agent": { "name": "petra-web", "labels": { "tenant": "petra" } },
            "rule": { "id": "31106", "level": 12, "description": "Bulk test" }
        }))
        .collect();
    let promo_bulk = app
        .post("/api/triage/promote")
        .json(json!({ "rawAlerts": raw_bulk, "tenant": "petra", "workspace": "soc" }))
        .await;
    promo_bulk.assert_ok();
    assert_eq!(promo_bulk.json()["chunkCount"], 2);
    assert_eq!(promo_bulk.json()["chunks"][0].as_array().unwrap().len(), 1000);
    assert_eq!(promo_bulk.json()["chunks"][1].as_array().unwrap().len(), 50);

    // 8. Promote merged group -> Case Audit History + resetWatermark + fetch-wazuh + handoff
    let promo = app
        .post("/api/triage/promote")
        .json(json!({
            "groupId": merged_id,
            "workspace": "asoc",
            "irisCaseId": "IRIS-99",
            "resetWatermark": true
        }))
        .await;
    promo.assert_ok();
    let p_body = promo.json();
    let hist_id = p_body["historyEntry"]["history_id"].as_str().unwrap().to_owned();
    let token = p_body["handoffToken"].as_str().unwrap().to_owned();

    // Watermark reset emptied queue
    assert_eq!(p_body["snapshot"]["groups"].as_array().unwrap().len(), 0);

    // Handoff retrieval
    app.get(format!("/api/triage/handoff/{token}"))
        .await
        .assert_ok()
        .assert_json(json!({
            "ok": true,
            "handoff": { "tenant": "petra", "workspace": "asoc" }
        }));

    // History list & fetch-wazuh
    app.get("/api/triage/history")
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true, "total": 2 }));

    app.post(format!("/api/triage/history/{hist_id}/fetch-wazuh"))
        .json(json!({}))
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true, "total": 2 }));

    // 9. Subsequent poll with Ollama down -> fallback NEEDS_REVIEW + unanalyzed; old IDs deduped
    tokio::time::sleep(Duration::from_millis(10)).await;
    ollama.set_behavior(OllamaBehavior::Down).await;
    wazuh
        .set_hits(vec![
            make_hit("m-1", &format_ms_iso(now_val - 40_000), Some("petra"), "web-p1", "31106", 12, "Old", "/.env", "1.1.1.1", "404", "curl", "/.env"),
            make_hit("m-new", &format_ms_iso(now_ms() - 1), Some("petra"), "web-p1", "31110", 10, "New alert", "/api/new", "3.3.3.3", "500", "curl", "Server error"),
        ])
        .await;

    let poll_down = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now" }))
        .await;
    poll_down.assert_ok();
    let q_down = poll_down.json()["snapshot"].clone();
    let d_groups = q_down["groups"].as_array().unwrap();
    assert_eq!(d_groups.len(), 1);
    assert_eq!(d_groups[0]["verdict"], "NEEDS_REVIEW");
    assert_eq!(d_groups[0]["unanalyzed"], true);
    assert!(!q_down["unanalyzedReasons"].as_array().unwrap().is_empty());
}

#[laravel::test]
async fn scenario_09_10_11_12_burst_split_remove_dismiss_purge_and_abort() {
    let dir = TempDirGuard::new("s09_12");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let now_val = now_ms();
    // 16 distinct candidates (> microBatchSize=8 -> 2 chunks) + 3 alerts sharing 1 candidate bucket for split/remove
    let mut hits = Vec::new();
    for i in 0..16 {
        hits.push(make_hit(
            &format!("burst-{i}"),
            &format_ms_iso(now_val - 20_000 + (i as i64 * 100)),
            Some("petra"),
            "petra-web",
            &format!("311{i:02}"),
            10,
            "Burst rule",
            &format!("/endpoint-{i}"),
            "10.1.1.1",
            "404",
            "Mozilla/5.0",
            "burst log",
        ));
    }
    hits.push(make_hit("split-a", &format_ms_iso(now_val - 5_000), Some("wicida"), "w1", "5555", 10, "Split rule", "/app/x", "9.9.9.1", "403", "UA", "log a"));
    hits.push(make_hit("split-b", &format_ms_iso(now_val - 4_000), Some("wicida"), "w1", "5555", 10, "Split rule", "/app/x", "9.9.9.2", "403", "UA", "log b"));
    hits.push(make_hit("split-c", &format_ms_iso(now_val - 3_000), Some("wicida"), "w1", "5555", 10, "Split rule", "/app/x", "9.9.9.3", "403", "UA", "log c"));
    wazuh.set_hits(hits).await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();

    let groups = app.get("/api/triage/queue").await.json()["groups"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(groups.len(), 17);
    assert!(ollama.requests.lock().await.len() >= 3);

    let split_target = groups
        .iter()
        .find(|g| g["tenant_mapped"] == "wicida")
        .unwrap()["group_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Split 1 alert out
    let split_res = app
        .post("/api/triage/split")
        .json(json!({
            "groupId": split_target,
            "alertIds": ["split-a"],
            "verdict": "TRUE_POSITIVE",
            "incidentTitle": "Split Attack"
        }))
        .await;
    split_res.assert_ok();
    assert_eq!(split_res.json()["sourceGroup"]["alert_count"], 2);
    assert_eq!(split_res.json()["newGroup"]["alert_count"], 1);
    assert_eq!(split_res.json()["newGroup"]["verdict"], "TRUE_POSITIVE");

    // Remove 1 alert from source group
    app.post("/api/triage/remove-alerts")
        .json(json!({ "groupId": split_target, "alertIds": ["split-b"] }))
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true, "removedCount": 1, "groupRemoved": false }));

    // Dismiss by verdict
    app.post("/api/triage/dismiss")
        .json(json!({ "verdict": "NEEDS_REVIEW" }))
        .await
        .assert_ok();

    // Purge database (includeHistory: false, resetWatermarkToNow: true)
    let purge = app
        .post("/api/triage/purge")
        .json(json!({ "clearState": true, "includeHistory": false, "resetWatermarkToNow": true }))
        .await;
    purge.assert_ok();
    assert!(purge.json()["clearedProcessed"].as_u64().unwrap() > 0);
    assert_eq!(purge.json()["snapshot"]["groups"].as_array().unwrap().len(), 0);

    // 12. In-flight poll aborted when reset occurs mid-flight
    ollama.set_behavior(OllamaBehavior::DelayNormal { delay_ms: 350 }).await;
    wazuh
        .set_hits(vec![make_hit(
            "inflight-1",
            &format_ms_iso(now_ms()),
            Some("petra"),
            "p1",
            "31106",
            12,
            "Slow",
            "/.env",
            "4.4.4.4",
            "404",
            "curl",
            "/.env",
        )])
        .await;

    let app_poll = app.clone();
    let app_reset = app.clone();
    let poll_fut = async move {
        app_poll
            .post("/api/triage/worker")
            .json(json!({ "action": "poll_now", "range": "1h" }))
            .await
    };
    let reset_fut = async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        app_reset.post("/api/triage/reset").json(json!({})).await.assert_ok();
    };
    let (poll_resp, ()) = tokio::join!(poll_fut, reset_fut);
    poll_resp.assert_ok();
    assert_eq!(poll_resp.json()["aborted"], true);
    assert_eq!(
        app.get("/api/triage/queue").await.json()["groups"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[laravel::test]
async fn scenario_13_14_isolated_batch24h_pull_and_extended_live_ranges() {
    let dir = TempDirGuard::new("s13_14");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, _ollama) = start_mock_ollama().await;

    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit("b24-1", &format_ms_iso(now_val - 2 * 3_600_000), Some("petra"), "p1", "31106", 12, "Env scan", "/.env", "8.8.8.8", "404", "l9scan", "/.env"),
            make_hit("b24-2", &format_ms_iso(now_val - 3 * 3_600_000), Some("petra"), "p2", "31106", 12, "Env scan", "/.env", "8.8.8.9", "404", "l9scan", "/.env"),
            make_hit("old-5d", &format_ms_iso(now_val - 5 * 24 * 3_600_000), Some("petra"), "p3", "31101", 8, "Old 5d", "/apps/form", "8.8.8.10", "404", "UA", "old"),
        ])
        .await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    // 13. Start isolated 24h pull -> 202
    app.post("/api/triage/batch24h/run")
        .json(json!({ "range": "24h" }))
        .await
        .assert_accepted()
        .assert_json(json!({ "ok": true, "started": true }));

    let mut final_b24 = Value::Null;
    for _ in 0..40 {
        let snap = app.get("/api/triage/batch24h").await.json();
        if snap["job"]["running"] == false && snap["job"]["phase"] == "done" {
            final_b24 = snap;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(final_b24["job"]["phase"], "done");
    assert_eq!(final_b24["groups"].as_array().unwrap().len(), 1);
    assert_eq!(final_b24["groups"][0]["alert_count"], 2);

    // Main triage queue MUST remain untouched (isolated!)
    let main_q = app.get("/api/triage/queue").await.json();
    assert_eq!(main_q["groups"].as_array().unwrap().len(), 0);
    assert!(main_q["watermarkTimestamp"].is_null());

    // Promote from batch24h & clear
    let b24_gid = final_b24["groups"][0]["group_id"].as_str().unwrap().to_owned();
    app.post("/api/triage/batch24h/promote")
        .json(json!({ "groupId": b24_gid, "workspace": "soc" }))
        .await
        .assert_ok();
    app.post("/api/triage/batch24h/clear")
        .json(json!({}))
        .await
        .assert_ok();

    // 14. Live Feed extended ranges: 7d includes 5d old alert; invalid custom from -> 400
    let live_7d = app.get("/api/triage/live?range=7d").await;
    live_7d.assert_ok();
    assert_eq!(live_7d.json()["displayedCount"], 3);

    app.get("/api/triage/live?from=not-a-date")
        .await
        .assert_bad_request();
}

#[laravel::test]
async fn scenario_15_16_17_exclusions_wildcard_suggest_ai_suggest_and_stats() {
    let dir = TempDirGuard::new("s15_17");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, _ollama) = start_mock_ollama().await;

    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit("ex-1", &format_ms_iso(now_val - 20_000), Some("petra"), "p1", "31101", 8, "Heartbeat", "/apps/v1/heartbeat", "10.9.9.1", "404", "MonitorBot", "/apps/v1/heartbeat"),
            make_hit("ex-2", &format_ms_iso(now_val - 15_000), Some("petra"), "p1", "31106", 12, "Real attack", "/.env", "45.9.9.1", "404", "sqlmap", "/.env"),
        ])
        .await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();

    let groups = app.get("/api/triage/queue").await.json()["groups"]
        .as_array()
        .unwrap()
        .clone();
    let hb_gid = groups
        .iter()
        .find(|g| g["alerts"][0]["alert_id"] == "ex-1")
        .unwrap()["group_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 17. Suggest & AI Suggest
    app.post("/api/triage/exclusions/suggest")
        .json(json!({ "groupId": hb_gid.clone() }))
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true, "tenant": "petra" }));

    app.post("/api/triage/exclusions/ai-suggest")
        .json(json!({ "groupId": hb_gid.clone() }))
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true, "tenant": "petra" }));

    // 15. ignore-exclude with explicit rules -> removes group & records excludedAlertMap + stats
    let ig = app
        .post("/api/triage/ignore-exclude")
        .json(json!({
            "groupId": hb_gid,
            "rules": [{
                "tenant": "petra",
                "target": "path",
                "mode": "wildcard",
                "pattern": "/apps/*/heartbeat",
                "ruleIds": ["31101"]
            }]
        }))
        .await;
    ig.assert_ok();
    let added_rule_id = ig.json()["rulesAdded"][0]["id"].as_str().unwrap().to_owned();

    // Stats check
    let stats = app.get("/api/triage/stats").await;
    stats.assert_ok();
    assert_eq!(stats.json()["summary"]["excludedAlerts"], 1);
    assert_eq!(stats.json()["summary"]["activeQueueGroups"], 1);

    // 16. Academic multi-endpoint wildcard rule via POST /api/triage/exclusions (201) + dedup (200)
    let rule_body = json!({
        "tenant": "petra",
        "target": "path",
        "mode": "wildcard",
        "pattern": "/siakad/*/krs/*",
        "ruleIds": ["31101"],
        "httpStatuses": ["404"]
    });
    app.post("/api/triage/exclusions")
        .json(rule_body.clone())
        .await
        .assert_created();
    app.post("/api/triage/exclusions")
        .json(rule_body)
        .await
        .assert_ok()
        .assert_json(json!({ "alreadyExisted": true }));

    // Delete heartbeat rule -> prunes excludedAlertMap & processedAlertIds so ex-1 returns on re-poll
    app.delete(format!("/api/triage/exclusions/{added_rule_id}"))
        .await
        .assert_ok();
    let re_poll = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    re_poll.assert_ok();
    assert_eq!(re_poll.json()["analyzedCount"], 1);
}

#[laravel::test]
async fn scenario_18_19_salvage_schema_fallback_and_custom_ollama_params() {
    let dir = TempDirGuard::new("s18_19");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let now_val = now_ms();
    wazuh
        .set_hits(vec![make_hit(
            "sal-1",
            &format_ms_iso(now_val - 10_000),
            Some("petra"),
            "p1",
            "31106",
            12,
            "SQLi",
            "/.env",
            "4.4.4.1",
            "404",
            "sqlmap",
            "/.env",
        )])
        .await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    // 19. Update only Ollama params -> preserves Wazuh & forwards custom params
    let upd = app
        .post("/api/triage/config")
        .json(json!({
            "ollama": {
                "temperature": 0.25,
                "numCtx": 8192,
                "numPredict": 2048,
                "topP": 0.9,
                "topK": 40,
                "repeatPenalty": 1.15,
                "keepAlive": "5m",
                "think": true
            }
        }))
        .await;
    upd.assert_ok();
    assert_eq!(upd.json()["config"]["wazuh"]["url"], wazuh_url);
    assert_eq!(upd.json()["config"]["wazuh"]["hasPassword"], true);

    // 18a. Truncated JSON salvage -> 0 unanalyzed
    ollama.set_behavior(OllamaBehavior::TruncatedSalvage).await;
    let p1 = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    p1.assert_ok();
    assert_eq!(p1.json()["snapshot"]["unanalyzedCount"], 0);
    assert_eq!(p1.json()["snapshot"]["groups"][0]["verdict"], "TRUE_POSITIVE");

    // Verify forwarded custom Ollama inference options (drop mutex before next request)
    let req0 = ollama.requests.lock().await[0].clone();
    assert_eq!(req0["options"]["temperature"], 0.25);
    assert_eq!(req0["options"]["num_ctx"], 8192);
    assert_eq!(req0["options"]["num_predict"], 2048);
    assert_eq!(req0["keep_alive"], "5m");
    assert_eq!(req0["think"], true);

    // 18b. Strict schema truncated -> automatic fallback to format: "json" -> 0 unanalyzed
    app.post("/api/triage/purge").json(json!({})).await.assert_ok();
    ollama
        .set_behavior(OllamaBehavior::StrictSchemaTruncatedThenJson)
        .await;
    let p2 = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    p2.assert_ok();
    assert_eq!(p2.json()["snapshot"]["unanalyzedCount"], 0);
}

#[laravel::test]
async fn scenario_21_22_23_24_toggles_reanalyze_catchup_resilience_and_diptera_config() {
    let dir = TempDirGuard::new("s21_24");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let app = create_with_data_dir(
        &dir.path,
        &[
            ("DIPTERA_URL", "http://diptera.example:8787"),
            ("KNOWN_TENANTS", "petra,wicida,sgu"),
        ],
    );
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit("tg-1", &format_ms_iso(now_val - 20_000), Some("petra"), "p1", "31106", 12, "Attack", "/.env", "5.5.5.1", "404", "sqlmap", "/.env"),
        ])
        .await;

    // 21. AI OFF toggle queues items as unanalyzed without calling Ollama
    app.post("/api/triage/worker")
        .json(json!({ "action": "ai_off" }))
        .await
        .assert_ok();
    let p_off = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now" }))
        .await;
    p_off.assert_ok();
    assert_eq!(p_off.json()["snapshot"]["unanalyzedCount"], 1);
    assert_eq!(ollama.requests.lock().await.len(), 0);

    // 22. reanalyze_ai with enableAi: true re-analyzes unanalyzed group -> 0 unanalyzed remaining
    let re = app
        .post("/api/triage/worker")
        .json(json!({ "action": "reanalyze_ai", "enableAi": true }))
        .await;
    re.assert_ok();
    assert_eq!(re.json()["snapshot"]["unanalyzedCount"], 0);
    assert_eq!(re.json()["snapshot"]["groups"][0]["verdict"], "TRUE_POSITIVE");

    // Chronological catch_up pulls gap since previous timestamp
    let gap_since = now_ms() - 30_000;
    wazuh
        .set_hits(vec![make_hit(
            "cu-1",
            &format_ms_iso(now_ms() - 5_000),
            Some("wicida"),
            "w1",
            "31101",
            9,
            "Catchup anomaly",
            "/unknown-gap",
            "6.6.6.1",
            "500",
            "UA",
            "gap alert",
        )])
        .await;
    let cu = app
        .post("/api/triage/worker")
        .json(json!({ "action": "resume_catch_up", "sinceIso": format_ms_iso(gap_since) }))
        .await;
    cu.assert_ok();
    assert_eq!(cu.json()["fetchedCount"], 1);
    assert_eq!(cu.json()["config"]["workerEnabled"], true);

    // Pause worker cleanly
    app.post("/api/triage/worker")
        .json(json!({ "action": "pause" }))
        .await
        .assert_ok();

    // 23a. Transient 503 auto-retry recovers automatically
    app.post("/api/triage/purge").json(json!({})).await.assert_ok();
    ollama
        .set_behavior(OllamaBehavior::Transient503ThenOk { remaining_fails: 1 })
        .await;
    let retry_poll = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    retry_poll.assert_ok();
    assert_eq!(retry_poll.json()["snapshot"]["unanalyzedCount"], 0);

    // 23b. Partial-failure poison batch split isolates poison candidate while sibling succeeds
    app.post("/api/triage/purge").json(json!({})).await.assert_ok();
    wazuh
        .set_hits(vec![
            make_hit("ok-sib", &format_ms_iso(now_val - 15_000), Some("petra"), "p1", "31106", 12, "Attack", "/.env", "7.7.7.1", "404", "sqlmap", "/.env"),
            make_hit("bad-sib", &format_ms_iso(now_val - 10_000), Some("petra"), "p1", "31199", 10, "Poison", "/poison-token", "7.7.7.2", "500", "UA", "poison"),
        ])
        .await;
    ollama
        .set_behavior(OllamaBehavior::PoisonCandidateFail {
            pattern: "poison-token".into(),
        })
        .await;
    let poison_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poison_res.assert_ok();
    let p_snap = poison_res.json()["snapshot"].clone();
    assert_eq!(p_snap["groups"].as_array().unwrap().len(), 2);
    assert_eq!(p_snap["unanalyzedCount"], 1);
    assert!(!p_snap["unanalyzedReasons"].as_array().unwrap().is_empty());

    // 24. Diptera integration config & knownTenants reflected in /config.js
    let cfg_js = app.get("/config.js").await;
    cfg_js.assert_ok();
    let txt = cfg_js.text();
    assert!(txt.contains("http://diptera.example:8787"));
    assert!(txt.contains("sgu"));
}

#[laravel::test]
async fn scenario_25_resolve_tenants_from_wazuh_and_reassign_groups() {
    let dir = TempDirGuard::new("s25");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, _ollama) = start_mock_ollama().await;

    let now_val = now_ms();
    // Poll an alert whose agent.name starts with "newcampus-" before "newcampus" is in knownTenants
    wazuh
        .set_hits(vec![make_hit(
            "rt-1",
            &format_ms_iso(now_val - 20_000),
            None,
            "newcampus-web-01",
            "31101",
            10,
            "Probe on unassigned host",
            "/.env",
            "8.8.8.1",
            "404",
            "sqlmap",
            "GET /.env",
        )])
        .await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();

    let pre_q = app.get("/api/triage/queue").await;
    pre_q.assert_ok();
    assert_eq!(pre_q.json()["groups"][0]["tenant_mapped"], "unassigned");

    // Now Wazuh Indexer has alerts with direct tenant label "newcampus" and group label "alphaorg"
    wazuh
        .set_hits(vec![
            make_hit(
                "rt-2",
                &format_ms_iso(now_val - 10_000),
                Some("newcampus"),
                "newcampus-web-01",
                "31101",
                10,
                "Labeled tenant",
                "/health",
                "8.8.8.2",
                "200",
                "Mozilla",
                "ok",
            ),
            json!({
                "_id": "rt-3",
                "_source": {
                    "@timestamp": format_ms_iso(now_val - 5_000),
                    "agent": { "id": "009", "name": "alpha-node-1", "labels": { "group": "alphaorg" } },
                    "rule": { "id": "31102", "level": 9, "description": "Group labeled" },
                    "data": { "srcip": "8.8.8.3", "url": "/ping", "http_status": "200" },
                    "full_log": "ping"
                }
            }),
        ])
        .await;

    let res = app
        .post("/api/triage/resolve-tenants")
        .json(json!({}))
        .await;
    res.assert_ok();
    let j = res.json();
    assert_eq!(j["ok"], true);
    assert_eq!(j["wazuhChecked"], true);
    let known: Vec<String> = j["knownTenants"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();
    assert!(known.contains(&"newcampus".to_owned()), "missing newcampus: {known:?}");
    assert!(known.contains(&"alphaorg".to_owned()), "missing alphaorg: {known:?}");
    assert_eq!(j["reassignedGroups"], 1);

    let post_q = app.get("/api/triage/queue").await;
    post_q.assert_ok();
    assert_eq!(post_q.json()["groups"][0]["tenant_mapped"], "newcampus");
}

#[laravel::test]
async fn scenario_26_ip_intel_config_ai_triage_exclusion_guard_and_handoff() {
    let dir = TempDirGuard::new("s26");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    // Bind a closed local port so IP Intel PG test fails cleanly without network egress
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    // 1. Save ipIntel config (postgres mode), verify password redaction & preservation on subsequent update
    let save_res = app
        .post("/api/triage/config")
        .json(json!({
            "ipIntel": {
                "enabled": true,
                "mode": "postgres",
                "pgHost": "127.0.0.1",
                "pgPort": closed_port,
                "pgDatabase": "ip_intel",
                "pgUser": "ip_intel_read_login",
                "pgPassword": "super-secret-pg-password",
                "pgSslMode": "disable",
                "queryTimeoutSec": 2,
                "cacheTtlSec": 300,
                "maxPromptIps": 5
            }
        }))
        .await;
    save_res.assert_ok();
    let cfg_json = app.get("/api/triage/config").await;
    cfg_json.assert_ok();
    let ip_cfg = &cfg_json.json()["config"]["ipIntel"];
    assert_eq!(ip_cfg["enabled"], true);
    assert_eq!(ip_cfg["mode"], "postgres");
    assert_eq!(ip_cfg["pgHost"], "127.0.0.1");
    assert_eq!(ip_cfg["pgPort"], closed_port);
    assert_eq!(ip_cfg["pgDatabase"], "ip_intel");
    assert_eq!(ip_cfg["pgUser"], "ip_intel_read_login");
    assert_eq!(ip_cfg["hasPassword"], true);
    assert!(ip_cfg.get("pgPassword").is_none());

    // Update without pgPassword preserves hasPassword == true
    let save_res2 = app
        .post("/api/triage/config")
        .json(json!({
            "ipIntel": {
                "cacheTtlSec": 600
            }
        }))
        .await;
    save_res2.assert_ok();
    assert_eq!(save_res2.json()["config"]["ipIntel"]["hasPassword"], true);
    assert_eq!(save_res2.json()["config"]["ipIntel"]["cacheTtlSec"], 600);

    // 2. test-ip-intel on unreachable port returns clean 4xx error JSON (not 500 panic)
    let test_pg = app
        .post("/api/triage/test-ip-intel")
        .json(json!({ "ipIntel": { "pgPort": closed_port } }))
        .await;
    assert!(
        matches!(test_pg.status().as_u16(), 400 | 504),
        "expected 400 or 504, got {}",
        test_pg.status()
    );
    assert!(test_pg.json()["error"].as_str().is_some());

    // 3. Prime IP Intel cache with a Malicious IP having critical outcome + fail-open for uncached IP
    let engine = app.resolve::<Arc<TriageEngine>>().await;
    let mut outcomes = std::collections::BTreeMap::new();
    outcomes.insert("success".to_owned(), 2);
    outcomes.insert("blocked".to_owned(), 15);
    let cache_doc = json!({
        "country_code": "NL",
        "isp": "EvilVPS Hosting",
        "asn": "AS99999",
        "abuse_score": 95,
        "vt_malicious": 7,
        "total_alert_count": 48,
        "first_seen": "2026-12-01T00:00:00Z",
        "last_seen": "2026-12-03T10:00:00Z",
        "attack_types": ["sqli", "env_probe"],
        "mitre_tactics": ["T1190", "T1595"],
        "target_hosts": ["web-01", "api-02"]
    });
    let summary = parse_ip_intel_record(
        "203.0.113.45",
        Some(&cache_doc),
        None,
        outcomes,
        vec!["203.0.113.99".to_owned()],
    );
    assert_eq!(summary.verdict, "Malicious");
    assert!(summary.has_critical_outcome);
    assert!(summary.composite_score >= 75);
    assert_eq!(summary.subnet24.as_deref(), Some("203.0.113.0/24"));
    engine.prime_ip_intel_cache(vec![summary]).await;

    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit(
                "ipi-1",
                &format_ms_iso(now_val - 20_000),
                Some("wicida"),
                "w-web-01",
                "31103",
                12,
                "SQL Injection attempt",
                "/api/v1/login?id=1 UNION SELECT",
                "203.0.113.45",
                "500",
                "sqlmap",
                "UNION SELECT 1,2,3",
            ),
            make_hit(
                "ipi-uncached",
                &format_ms_iso(now_val - 10_000),
                Some("wicida"),
                "w-web-02",
                "31101",
                8,
                "Normal 404 from uncached IP",
                "/apps/form/missing",
                "198.51.100.77",
                "404",
                "Mozilla/5.0",
                "GET /apps/form/missing",
            ),
        ])
        .await;

    ollama.requests.lock().await.clear();
    let poll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll_res.assert_ok();

    // Verify Ollama micro-batch prompt received ip_intel enrichment
    let recorded_reqs = ollama.requests.lock().await.clone();
    assert!(!recorded_reqs.is_empty());
    let prompt_str = recorded_reqs.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
    assert!(prompt_str.contains("ip_intel"), "prompt missing ip_intel: {prompt_str}");
    assert!(prompt_str.contains("EvilVPS Hosting"), "prompt missing ISP: {prompt_str}");
    assert!(prompt_str.contains("203.0.113.0/24"), "prompt missing subnet24: {prompt_str}");
    assert!(prompt_str.contains("critical_outcome"), "prompt missing critical_outcome: {prompt_str}");

    // Verify queue group stores ip_intel and uncached IP failed open cleanly
    let q_res = app.get("/api/triage/queue").await;
    q_res.assert_ok();
    let groups = q_res.json()["groups"].as_array().unwrap().clone();
    assert_eq!(groups.len(), 2);
    let malicious_grp = groups
        .iter()
        .find(|g| g["source_ips"].as_array().unwrap().iter().any(|ip| ip == "203.0.113.45"))
        .expect("missing malicious group");
    assert_eq!(malicious_grp["ip_intel"][0]["isp"], "EvilVPS Hosting");
    assert_eq!(malicious_grp["ip_intel"][0]["verdict"], "Malicious");
    assert_eq!(malicious_grp["ip_intel"][0]["hasCriticalOutcome"], true);
    let malicious_gid = malicious_grp["group_id"].as_str().unwrap().to_owned();

    // 4. AI Exclusion Suggest: prompt gets IP Intel & guard blocks risky src_ip exclusion
    *ollama.custom_exclusion_rules.lock().await = Some(vec![
        json!({
            "tenant": "wicida",
            "target": "src_ip",
            "mode": "wildcard",
            "pattern": "203.0.113.45",
            "ruleIds": ["31101"],
            "note": "Should be blocked by IP Intel guard"
        }),
        json!({
            "tenant": "wicida",
            "target": "path",
            "mode": "wildcard",
            "pattern": "/api/v1/login*",
            "ruleIds": ["31101"],
            "httpStatuses": ["500"],
            "srcIps": ["203.0.113.45", "10.0.0.1"],
            "note": "Safe path with risky IP stripped"
        }),
    ]);
    ollama.requests.lock().await.clear();
    let ex_sug = app
        .post("/api/triage/exclusions/ai-suggest")
        .json(json!({ "isQueue": true, "groupId": malicious_gid }))
        .await;
    ex_sug.assert_ok();
    let sug_reqs = ollama.requests.lock().await.clone();
    let sug_prompt = sug_reqs[0].to_string();
    assert!(sug_prompt.contains("EvilVPS Hosting"), "exclusion prompt missing IP Intel: {sug_prompt}");
    let rules = ex_sug.json()["rules"].as_array().unwrap().clone();
    assert!(
        !rules.iter().any(|r| r["target"] == "src_ip" && r["pattern"] == "203.0.113.45"),
        "risky src_ip exclusion rule was not dropped: {rules:?}"
    );
    let path_rule = rules.iter().find(|r| r["target"] == "path").expect("missing path rule");
    let src_ips: Vec<String> = path_rule["srcIps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();
    assert!(!src_ips.contains(&"203.0.113.45".to_owned()), "risky IP remained in srcIps: {src_ips:?}");
    assert!(src_ips.contains(&"10.0.0.1".to_owned()));
    assert!(ex_sug.json()["reasoning"].as_str().unwrap().contains("IP Intel Guard"));

    // 5. Promote to Diptera Handoff includes top-level ipIntel & ipIntelSummary without mutating raw alert chunks
    let promo = app
        .post("/api/triage/promote")
        .json(json!({ "groupId": malicious_gid, "workspace": "asoc" }))
        .await;
    promo.assert_ok();
    let promo_json = promo.json();
    let token = promo_json["handoffToken"].as_str().unwrap().to_owned();
    assert_eq!(promo_json["ipIntel"][0]["ip"], "203.0.113.45");
    assert!(
        promo_json["ipIntelSummary"]
            .as_str()
            .unwrap()
            .contains("EvilVPS Hosting")
    );

    let handoff = app.get(format!("/api/triage/handoff/{token}")).await;
    handoff.assert_ok();
    let hj = handoff.json()["handoff"].clone();
    assert_eq!(hj["ipIntel"][0]["ip"], "203.0.113.45");
    assert!(hj["ipIntelSummary"].as_str().unwrap().contains("Local Neuropetra"));
    assert!(hj["ipIntelSummary"].as_str().unwrap().contains("| `203.0.113.45` |"));
    let raw_alert = &hj["chunks"][0][0];
    assert!(raw_alert.get("ip_intel").is_none());
    assert!(raw_alert.get("ipIntel").is_none());
}

#[laravel::test]
async fn scenario_27_neuropetra_sidecar_http_enrichment() {
    let dir = TempDirGuard::new("s27");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let recorded_sidecar_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let queries_ref = Arc::clone(&recorded_sidecar_queries);
    let sidecar_router = Router::new().route(
        "/ip-intel",
        get(
            |State(queries): State<Arc<Mutex<Vec<String>>>>,
             Query(params): Query<std::collections::HashMap<String, String>>| async move {
                let ips_param = params.get("ips").cloned().unwrap_or_default();
                queries.lock().await.push(ips_param.clone());
                let requested: Vec<String> = ips_param
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();

                let mut cached = serde_json::Map::new();
                for ip in requested {
                    if ip == "203.0.113.55" {
                        cached.insert(
                            ip,
                            json!({
                                "reputation_source": "abuseipdb",
                                "abuse_score": 90,
                                "country_code": "RU",
                                "isp": "BadHost",
                                "geo_json": { "countryCode": "RU", "isp": "BadHost", "as": "AS64555 BadHost" },
                                "total_alert_count": 30,
                                "attack_types": ["sql_injection"]
                            }),
                        );
                    } else if ip == "198.51.100.22" {
                        cached.insert(
                            ip,
                            json!({
                                "reputation_source": "virustotal",
                                "isp": "Pending batch query",
                                "reputation_json": {
                                    "attributes": {
                                        "last_analysis_stats": { "malicious": 6 }
                                    }
                                }
                            }),
                        );
                    } else if ip == "104.16.10.10" {
                        cached.insert(
                            ip,
                            json!({
                                "reputation_source": "cdn_edge",
                                "isp": "Cloudflare, Inc.",
                                "geo_json": { "isp": "Cloudflare, Inc.", "as": "AS13335 Cloudflare, Inc." }
                            }),
                        );
                    }
                }

                (
                    StatusCode::OK,
                    AxumJson(json!({
                        "status": "ok",
                        "connected": true,
                        "cached": cached
                    })),
                )
            },
        ),
        )
        .with_state(queries_ref);

    let sidecar_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sidecar_addr = sidecar_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(sidecar_listener, sidecar_router).await;
    });
    let sidecar_url = format!("http://{sidecar_addr}");

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    let save_res = app
        .post("/api/triage/config")
        .json(json!({
            "ipIntel": {
                "enabled": true,
                "mode": "sidecar",
                "sidecarUrl": sidecar_url,
                "queryTimeoutSec": 5,
                "cacheTtlSec": 300,
                "maxPromptIps": 5
            }
        }))
        .await;
    save_res.assert_ok();
    assert_eq!(save_res.json()["config"]["ipIntel"]["mode"], "sidecar");
    assert_eq!(save_res.json()["config"]["ipIntel"]["sidecarUrl"], sidecar_url);

    let test_sc = app
        .post("/api/triage/test-ip-intel")
        .json(json!({ "ipIntel": { "mode": "sidecar", "sidecarUrl": sidecar_url } }))
        .await;
    test_sc.assert_ok();
    assert_eq!(test_sc.json()["ok"], true);
    assert_eq!(test_sc.json()["mode"], "sidecar");

    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit(
                "np-bad",
                &format_ms_iso(now_val - 40_000),
                Some("wicida"),
                "w-web-01",
                "31103",
                12,
                "SQL Injection attempt",
                "/api/login?id=1 UNION SELECT",
                "203.0.113.55",
                "500",
                "sqlmap",
                "UNION SELECT 1,2",
            ),
            make_hit(
                "np-vt",
                &format_ms_iso(now_val - 30_000),
                Some("wicida"),
                "w-web-02",
                "31104",
                10,
                "Nested VT malicious host",
                "/.env",
                "198.51.100.22",
                "404",
                "l9scan",
                "GET /.env",
            ),
            make_hit(
                "np-cdn",
                &format_ms_iso(now_val - 20_000),
                Some("wicida"),
                "w-web-03",
                "31101",
                8,
                "Cloudflare edge 404",
                "/apps/form/check",
                "104.16.10.10",
                "404",
                "Mozilla/5.0",
                "GET /apps/form/check",
            ),
            make_hit(
                "np-priv",
                &format_ms_iso(now_val - 10_000),
                Some("wicida"),
                "w-web-04",
                "31102",
                8,
                "Internal RFC1918 traffic",
                "/apps/form/internal",
                "10.10.1.5",
                "404",
                "Mozilla/5.0",
                "GET /apps/form/internal",
            ),
        ])
        .await;

    ollama.requests.lock().await.clear();
    recorded_sidecar_queries.lock().await.clear();

    let poll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll_res.assert_ok();

    // Verify private IP 10.10.1.5 was never queried on Sidecar
    let sidecar_calls = recorded_sidecar_queries.lock().await.join(",");
    assert!(sidecar_calls.contains("203.0.113.55"));
    assert!(sidecar_calls.contains("198.51.100.22"));
    assert!(sidecar_calls.contains("104.16.10.10"));
    assert!(!sidecar_calls.contains("10.10.1.5"), "private IP was queried: {sidecar_calls}");

    // Verify Ollama prompt got enriched Neuropetra intel
    let prompt_str = ollama
        .requests
        .lock()
        .await
        .iter()
        .filter_map(|req| {
            req.pointer("/messages/1/content")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(prompt_str.contains("BadHost"), "missing BadHost in prompt: {prompt_str}");
    assert!(prompt_str.contains("AS64555"), "missing AS64555 in prompt: {prompt_str}");
    assert!(prompt_str.contains("\"vt_malicious\":6"), "missing nested VT count: {prompt_str}");
    assert!(prompt_str.contains("\"reputation_source\":\"virustotal\""), "missing reputation_source: {prompt_str}");

    let q_res = app.get("/api/triage/queue").await;
    q_res.assert_ok();
    let groups = q_res.json()["groups"].as_array().unwrap().clone();

    let vt_grp = groups
        .iter()
        .find(|g| g["source_ips"].as_array().unwrap().iter().any(|ip| ip == "198.51.100.22"))
        .expect("missing VT group");
    assert!(vt_grp["ip_intel"][0].get("isp").is_none(), "placeholder ISP was not stripped");
    assert_eq!(vt_grp["ip_intel"][0]["vtMalicious"], 6);
    assert_eq!(vt_grp["ip_intel"][0]["reputationSource"], "virustotal");

    let cdn_grp = groups
        .iter()
        .find(|g| g["source_ips"].as_array().unwrap().iter().any(|ip| ip == "104.16.10.10"))
        .expect("missing CDN group");
    assert_eq!(cdn_grp["ip_intel"][0]["verdict"], "CDN Edge");
    assert_eq!(cdn_grp["ip_intel"][0]["compositeScore"], 0);

    let bad_grp = groups
        .iter()
        .find(|g| g["source_ips"].as_array().unwrap().iter().any(|ip| ip == "203.0.113.55"))
        .expect("missing BadHost group");
    let bad_gid = bad_grp["group_id"].as_str().unwrap().to_owned();

    let promo = app
        .post("/api/triage/promote")
        .json(json!({ "groupId": bad_gid, "workspace": "asoc" }))
        .await;
    promo.assert_ok();
    let token = promo.json()["handoffToken"].as_str().unwrap().to_owned();
    let handoff = app.get(format!("/api/triage/handoff/{token}")).await;
    handoff.assert_ok();
    let hj = handoff.json()["handoff"].clone();
    assert!(
        hj["ipIntelSummary"]
            .as_str()
            .unwrap()
            .contains("### Ringkasan IP Intel (Local Neuropetra)")
    );
    assert!(hj["chunks"][0][0].get("ip_intel").is_none());
}

#[laravel::test]
async fn scenario_28_ignore_exclude_group_ids_and_selected_alert_ids() {
    let dir = TempDirGuard::new("s28");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, _ollama) = start_mock_ollama().await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit(
                "ie-grp-1",
                &format_ms_iso(now_val - 30_000),
                Some("ikmicirebon"),
                "lms-web",
                "31533",
                10,
                "POST noise service.php",
                "/lib/ajax/service.php?info=core_get_fragment",
                "198.51.100.11",
                "200",
                "Mozilla/5.0",
                "POST /lib/ajax/service.php",
            ),
            make_hit(
                "ie-sub-1",
                &format_ms_iso(now_val - 20_000),
                Some("petra"),
                "app-01",
                "31101",
                8,
                "App check 1",
                "/apps/form/step1",
                "198.51.100.20",
                "404",
                "Mozilla/5.0",
                "GET /apps/form/step1",
            ),
            make_hit(
                "ie-sub-2",
                &format_ms_iso(now_val - 10_000),
                Some("petra"),
                "app-01",
                "31101",
                8,
                "App check 2",
                "/apps/form/step2",
                "198.51.100.20",
                "404",
                "Mozilla/5.0",
                "GET /apps/form/step2",
            ),
        ])
        .await;

    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();

    let q_res = app.get("/api/triage/queue").await;
    q_res.assert_ok();
    let groups = q_res.json()["groups"].as_array().unwrap().clone();
    let ikmi_gid = groups
        .iter()
        .find(|g| g["tenant_mapped"] == "ikmicirebon")
        .expect("missing ikmicirebon group")["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let petra_grp = groups
        .iter()
        .find(|g| g["tenant_mapped"] == "petra")
        .expect("missing petra group");
    let petra_gid = petra_grp["group_id"].as_str().unwrap().to_owned();
    assert_eq!(petra_grp["alerts"].as_array().unwrap().len(), 2);

    // 1. UI pattern with groupIds array (no groupId) succeeds & removes whole group
    let ig_group_ids = app
        .post("/api/triage/ignore-exclude")
        .json(json!({
            "groupIds": [ikmi_gid],
            "rules": [{
                "tenant": "ikmicirebon",
                "target": "path",
                "mode": "contains",
                "pattern": "/lib/ajax/service.php?info=core_get_fragment",
                "ruleIds": ["31533"],
                "httpStatuses": ["200"]
            }]
        }))
        .await;
    ig_group_ids.assert_ok();
    assert_eq!(ig_group_ids.json()["ok"], true);
    assert_eq!(ig_group_ids.json()["removedGroups"], 1);
    assert!(
        ig_group_ids.json()["rulesAdded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["pattern"] == "/lib/ajax/service.php?info=core_get_fragment")
    );

    // 2. UI pattern with groupId + alertIds removes only selected alert from multi-alert group
    let ig_alert_ids = app
        .post("/api/triage/ignore-exclude")
        .json(json!({
            "groupId": petra_gid,
            "alertIds": ["ie-sub-1"],
            "rules": [{
                "tenant": "petra",
                "target": "path",
                "mode": "contains",
                "pattern": "/apps/form/step1",
                "ruleIds": ["31101"],
                "httpStatuses": ["404"]
            }]
        }))
        .await;
    ig_alert_ids.assert_ok();
    assert_eq!(ig_alert_ids.json()["ok"], true);
    let post_groups = ig_alert_ids.json()["snapshot"]["groups"].as_array().unwrap().clone();
    assert!(!post_groups.iter().any(|g| g["tenant_mapped"] == "ikmicirebon"));
    let updated_petra = post_groups
        .iter()
        .find(|g| g["group_id"] == petra_gid)
        .expect("petra group should retain remaining alert");
    let remaining_ids: Vec<String> = updated_petra["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["alert_id"].as_str().map(ToOwned::to_owned))
        .collect();
    assert_eq!(remaining_ids, vec!["ie-sub-2".to_owned()]);
}

#[laravel::test]
async fn scenario_29_config_persistence_no_cache_and_live_model_reload() {
    let dir = TempDirGuard::new("sc29");
    let app = create_with_data_dir(&dir.path, &[]);
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let initial_model = "hf.co/Triago/NVIDIA-Nemotron-Nano-12B-v2-Q8_0-GGUF:Q8_0";
    let switched_model = "qwen2.5:7b";

    // Configure microBatchSize = 1 so 2 distinct candidate buckets run as 2 separate chunks
    app.post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true, "defaultFetchSize": 0 },
            "ollama": {
                "baseUrl": ollama_url,
                "model": initial_model,
                "microBatchSize": 1
            }
        }))
        .await
        .assert_ok();

    let cfg_get = app.get("/api/triage/config").await;
    cfg_get.assert_ok();
    cfg_get.assert_header("cache-control", "no-store, no-cache, must-revalidate");
    assert_eq!(cfg_get.json()["config"]["ollama"]["model"], initial_model);
    assert_eq!(cfg_get.json()["config"]["wazuh"]["defaultFetchSize"], 0);

    // Check disk persistence in triage_config.json
    let disk_raw = std::fs::read_to_string(dir.path.join("triage_config.json"))
        .expect("triage_config.json should exist on disk");
    let disk_json: Value = serde_json::from_str(&disk_raw).unwrap();
    assert_eq!(disk_json["ollama"]["model"], initial_model);

    // Seed 2 distinct attack paths so 2 micro-batch chunks execute sequentially
    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit(
                "sc29-1",
                &format_ms_iso(now_val - 20_000),
                Some("petra"),
                "web-01",
                "31101",
                10,
                "Probe .env",
                "/.env",
                "203.0.113.10",
                "404",
                "curl/8.0",
                "GET /.env",
            ),
            make_hit(
                "sc29-2",
                &format_ms_iso(now_val - 10_000),
                Some("petra"),
                "web-01",
                "31102",
                10,
                "Probe .git",
                "/.git/config",
                "203.0.113.11",
                "404",
                "curl/8.0",
                "GET /.git/config",
            ),
        ])
        .await;

    ollama.set_behavior(OllamaBehavior::DelayNormal { delay_ms: 250 }).await;

    let app_poll = app.clone();
    let app_switch = app.clone();
    let ollama_obs = ollama.clone();

    let poll_fut = async move {
        app_poll
            .post("/api/triage/worker")
            .json(json!({ "action": "poll_now", "range": "1h" }))
            .await
    };
    let switch_fut = async move {
        for _ in 0..40 {
            if !ollama_obs.requests.lock().await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        app_switch
            .post("/api/triage/config")
            .json(json!({ "ollama": { "model": switched_model } }))
            .await
    };

    let (poll_res, switch_res) = tokio::join!(poll_fut, switch_fut);
    poll_res.assert_ok();
    switch_res.assert_ok();
    assert_eq!(switch_res.json()["config"]["ollama"]["model"], switched_model);

    let reqs = ollama.requests.lock().await.clone();
    assert_eq!(reqs.len(), 2, "expected 2 micro-batch requests");
    let models_seen: Vec<&str> = reqs
        .iter()
        .filter_map(|r| r.get("model").and_then(Value::as_str))
        .collect();
    assert_eq!(models_seen[0], initial_model);
    assert_eq!(models_seen[1], switched_model);

    // Subsequent GET still returns updated model and workerStatus reports it
    let after_get = app.get("/api/triage/config").await;
    after_get.assert_ok();
    after_get.assert_header("cache-control", "no-store, no-cache, must-revalidate");
    assert_eq!(after_get.json()["config"]["ollama"]["model"], switched_model);

    let queue_res = app.get("/api/triage/queue").await;
    queue_res.assert_ok();
    assert_eq!(
        queue_res.json()["workerStatus"]["aiModel"],
        switched_model
    );
}

#[laravel::test]
async fn scenario_30_unlimited_and_paginated_wazuh_fetch() {
    let dir = TempDirGuard::new("sc30");
    let app = create_with_data_dir(&dir.path, &[]);
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, _ollama) = start_mock_ollama().await;

    // Seed 1,250 hits (> 1,000 single-page OpenSearch limit) across two tenants/paths
    let base_ts = now_ms() - 600_000;
    let total_alerts = 1250usize;
    let mut hits = Vec::with_capacity(total_alerts);
    for i in 0..total_alerts {
        hits.push(make_hit(
            &format!("bulk-{i:04}"),
            &format_ms_iso(base_ts + (i as i64) * 100),
            Some("wicida"),
            "app-node-1",
            if i % 2 == 0 { "31101" } else { "31102" },
            9,
            "Web scan noise",
            if i % 2 == 0 { "/.env" } else { "/wp-login.php" },
            &format!("198.51.100.{}", (i % 200) + 1),
            "404",
            "python-requests/2.31",
            "GET /.env HTTP/1.1",
        ));
    }
    wazuh.set_hits(hits).await;

    app.post("/api/triage/config")
        .json(json!({
            "aiEnabled": false,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true, "defaultFetchSize": 0 },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:7b" }
        }))
        .await
        .assert_ok();

    // 1. Live feed with size=0 (unlimited) returns all 1,250 alerts via multi-page search_after
    let live_res = app.get("/api/triage/live?range=1h&size=0").await;
    live_res.assert_ok();
    assert_eq!(live_res.json()["rawCount"], total_alerts);
    assert_eq!(live_res.json()["displayedCount"], total_alerts);

    // 2. Manual poll_now with size=0 (unlimited) fetches all 1,250 alerts (not capped at 200/1000)
    let poll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h", "size": 0 }))
        .await;
    poll_res.assert_ok();
    assert_eq!(poll_res.json()["fetchedCount"], total_alerts);

    // 3. Batch 24h pull with size=0 fetches all 1,250 alerts as well
    let b24_start = app
        .post("/api/triage/batch24h/run")
        .json(json!({ "range": "24h", "size": 0 }))
        .await;
    assert_eq!(b24_start.status().as_u16(), 202);
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let snap = app.get("/api/triage/batch24h").await;
        snap.assert_ok();
        let body = snap.json();
        if body["job"]["running"] == false && body["job"]["phase"] == "done" {
            assert_eq!(body["job"]["fetchedCount"], total_alerts);
            return;
        }
    }
    panic!("batch24h unlimited fetch did not finish in time");
}

#[laravel::test]
async fn scenario_31_incident_correlation_agent_flooding_and_encrypted_config() {
    use app::services::triage::grouping::append_semantic_groups_to_list;
    use app::services::triage::models::{AgentRef, AlertWrapper, TriageGroup};

    let dir = TempDirGuard::new("sc31");
    let app = create_with_data_dir(&dir.path, &[]);
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let wazuh_secret = "WazuhReadOnlySecret#2026!";
    let pg_secret = "PgIpIntelSecret#2026!";

    // 1. Unified save of all settings encrypts secrets on disk and restricts file permissions
    app.post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": {
                "url": wazuh_url,
                "username": "kibanaro",
                "password": wazuh_secret,
                "allowSelfSigned": true
            },
            "ollama": {
                "baseUrl": ollama_url,
                "model": "qwen2.5:7b"
            },
            "diptera": {
                "url": "https://diptera.example.local",
                "defaultWorkspace": "asoc"
            },
            "knownTenants": ["wicida"],
            "ipIntel": {
                "enabled": true,
                "mode": "postgres",
                "pgHost": "127.0.0.1",
                "pgPort": 5433,
                "pgDatabase": "ip_intel",
                "pgUser": "ip_intel_read_login",
                "pgPassword": pg_secret
            }
        }))
        .await
        .assert_ok();

    let disk_cfg_path = dir.path.join("triage_config.json");
    let disk_raw = std::fs::read_to_string(&disk_cfg_path).expect("triage_config.json missing");
    assert!(
        !disk_raw.contains(wazuh_secret) && !disk_raw.contains(pg_secret),
        "plaintext secrets must never appear on disk"
    );
    let disk_json: Value = serde_json::from_str(&disk_raw).unwrap();
    assert!(
        disk_json["wazuh"]["password"]
            .as_str()
            .is_some_and(|s| s.starts_with("enc:v1:"))
    );
    assert!(
        disk_json["ipIntel"]["pgPassword"]
            .as_str()
            .is_some_and(|s| s.starts_with("enc:v1:"))
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cfg_mode = std::fs::metadata(&disk_cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(cfg_mode & 0o077, 0, "triage_config.json must not be group/world accessible");
        let key_path = dir.path.join(".providence_config.key");
        if key_path.exists() {
            let key_mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(key_mode & 0o077, 0, ".providence_config.key must not be group/world accessible");
        }
    }

    // Reload app from the same encrypted disk config & verify passwords and upgraded SOC prompt
    let reloaded = create_with_data_dir(&dir.path, &[]);
    let cfg_get = reloaded.get("/api/triage/config").await;
    cfg_get.assert_ok();
    assert_eq!(cfg_get.json()["config"]["wazuh"]["hasPassword"], true);
    assert_eq!(cfg_get.json()["config"]["ipIntel"]["hasPassword"], true);
    assert!(
        cfg_get.json()["config"]["ollama"]["systemPrompt"]
            .as_str()
            .is_some_and(|s| s.contains("MATRIKS KLASIFIKASI (INTENT × OUTCOME)"))
    );

    // 2. Seed Wazuh Rule 202 (90% full) + Rule 203 (overflow) on wicida / server-sebatik
    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            json!({
                "_id": "af-202-1",
                "_source": {
                    "@timestamp": format_ms_iso(now_val - 30_000),
                    "agent": { "id": "026", "name": "server-sebatik", "labels": { "tenant": "wicida" } },
                    "rule": {
                        "id": "202",
                        "level": 7,
                        "description": "Agent event queue is 90% full.",
                        "groups": ["wazuh", "agent_flooding"]
                    },
                    "decoder": { "parent": "wazuh", "name": "wazuh" },
                    "location": "wazuh-agent",
                    "full_log": "wazuh: Agent buffer: '90%'."
                }
            }),
            json!({
                "_id": "af-203-1",
                "_source": {
                    "@timestamp": format_ms_iso(now_val - 10_000),
                    "agent": { "id": "026", "name": "server-sebatik", "labels": { "tenant": "wicida" } },
                    "rule": {
                        "id": "203",
                        "level": 9,
                        "description": "Agent event queue overflow on server-sebatik",
                        "groups": ["wazuh", "agent_flooding"]
                    },
                    "decoder": { "parent": "wazuh", "name": "wazuh" },
                    "location": "wazuh-agent",
                    "full_log": "wazuh: Agent buffer: 'flooded'."
                }
            }),
        ])
        .await;

    let poll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll_res.assert_ok();

    // Verify both candidates arrived in a single micro-batch with enriched rule_groups/location context
    let oreqs = ollama.requests.lock().await.clone();
    assert_eq!(oreqs.len(), 1);
    let user_msg = oreqs[0]["messages"][1]["content"].as_str().unwrap_or("");
    assert!(user_msg.contains("agent_flooding"));
    assert!(user_msg.contains("first_seen"));

    let q_res = app.get("/api/triage/queue").await;
    q_res.assert_ok();
    let groups = q_res.json()["groups"].as_array().unwrap().clone();
    assert_eq!(
        groups.len(),
        1,
        "Rule 202 and Rule 203 agent_flooding on server-sebatik must merge into 1 incident"
    );
    let grp = &groups[0];
    assert_eq!(grp["tenant_mapped"], "wicida");
    assert_eq!(grp["alert_count"], 2);
    assert_eq!(grp["max_rule_level"], 9);
    assert_eq!(grp["verdict"], "NEEDS_REVIEW");
    let rule_ids: Vec<&str> = grp["rule_ids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(rule_ids.contains(&"202") && rule_ids.contains(&"203"));

    // 3. Multi-stage incident sharing the same group_key escalates NEEDS_REVIEW -> TRUE_POSITIVE
    let mut list = vec![TriageGroup {
        group_id: "grp-stage-1".into(),
        verdict: "NEEDS_REVIEW".into(),
        unanalyzed: false,
        group_key: "kampanye-203-0-113-5".into(),
        incident_title: "Reconnaissance awal".into(),
        tenant_mapped: "petra".into(),
        max_rule_level: 7,
        severity_label: "Medium".into(),
        agents: vec![AgentRef { id: "01".into(), name: "web-01".into() }],
        agent_name: "web-01".into(),
        source_ips: vec!["203.0.113.5".into()],
        rule_ids: vec!["31101".into()],
        alert_count: 1,
        ai_reasoning: "Probing awal 404".into(),
        ai_model: String::new(),
        first_seen: None,
        last_seen: None,
        ip_intel: Vec::new(),
        pre_score: None,
        pre_score_route: None,
        score_signals: Vec::new(),
        rules_version: None,
        lane: None,
        lane_group_key: None,
        rule_counts: BTreeMap::new(),
        unique_values: Vec::new(),
        dpkg_same_hour: Vec::new(),
        ip_also_in_lane4: false,
        misp_match: false,
        misp_details: Vec::new(),
        alerts: vec![AlertWrapper {
            alert_id: "st-1".into(),
            raw_wazuh_alert: json!({ "rule": { "id": "31101", "level": 7 } }),
        }],
    }];
    let stage2 = TriageGroup {
        group_id: "grp-stage-2".into(),
        verdict: "TRUE_POSITIVE".into(),
        unanalyzed: false,
        group_key: "kampanye-203-0-113-5".into(),
        incident_title: "Eksploitasi SQLi Lanjutan".into(),
        tenant_mapped: "petra".into(),
        max_rule_level: 12,
        severity_label: "High".into(),
        agents: vec![AgentRef { id: "01".into(), name: "web-01".into() }],
        agent_name: "web-01".into(),
        source_ips: vec!["203.0.113.5".into()],
        rule_ids: vec!["31103".into()],
        alert_count: 1,
        ai_reasoning: "Payload UNION SELECT terdeteksi".into(),
        ai_model: String::new(),
        first_seen: None,
        last_seen: None,
        ip_intel: Vec::new(),
        pre_score: None,
        pre_score_route: None,
        score_signals: Vec::new(),
        rules_version: None,
        lane: None,
        lane_group_key: None,
        rule_counts: BTreeMap::new(),
        unique_values: Vec::new(),
        dpkg_same_hour: Vec::new(),
        ip_also_in_lane4: false,
        misp_match: false,
        misp_details: Vec::new(),
        alerts: vec![AlertWrapper {
            alert_id: "st-2".into(),
            raw_wazuh_alert: json!({ "rule": { "id": "31103", "level": 12 } }),
        }],
    };
    append_semantic_groups_to_list(&mut list, vec![stage2]);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].verdict, "TRUE_POSITIVE");
    assert_eq!(list[0].alert_count, 2);
    assert_eq!(list[0].incident_title, "Eksploitasi SQLi Lanjutan");
}

#[laravel::test]
async fn scenario_32_ai_evaluations_scoring_model_comparison_and_correction() {
    let dir = TempDirGuard::new("sc32");
    let app = create_with_data_dir(&dir.path, &[]);
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, _ollama) = start_mock_ollama().await;

    app.post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:7b" }
        }))
        .await
        .assert_ok();

    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit(
                "ev-1",
                &format_ms_iso(now_val - 30_000),
                Some("petra"),
                "web-01",
                "31106",
                12,
                "Env scan",
                "/.env",
                "203.0.113.40",
                "404",
                "sqlmap",
                "GET /.env",
            ),
            make_hit(
                "ev-2",
                &format_ms_iso(now_val - 20_000),
                Some("wicida"),
                "app-02",
                "31101",
                8,
                "Odd query",
                "/weird-endpoint",
                "198.51.100.55",
                "500",
                "Mozilla/5.0",
                "GET /weird-endpoint",
            ),
        ])
        .await;

    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();

    let q_res = app.get("/api/triage/queue").await;
    q_res.assert_ok();
    let groups = q_res.json()["groups"].as_array().unwrap().clone();
    let tp_gid = groups
        .iter()
        .find(|g| g["verdict"] == "TRUE_POSITIVE")
        .expect("missing TP group")["group_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let rev_gid = groups
        .iter()
        .find(|g| g["verdict"] == "NEEDS_REVIEW")
        .expect("missing NEEDS_REVIEW group")["group_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Confirm TP group (score 5)
    let ev1 = app
        .post("/api/triage/evaluations")
        .json(json!({
            "groupId": tp_gid,
            "source": "queue",
            "analystVerdict": "TRUE_POSITIVE",
            "score": 5,
            "note": "Deteksi /.env akurat",
            "applyVerdict": true
        }))
        .await;
    ev1.assert_ok();
    assert_eq!(ev1.json()["evaluation"]["isCorrect"], true);
    assert_eq!(ev1.json()["evaluation"]["aiModel"], "qwen2.5:7b");

    // 2. Correct NEEDS_REVIEW -> TRUE_POSITIVE (missed attack FN, applyVerdict updates queue)
    let ev2 = app
        .post("/api/triage/evaluations")
        .json(json!({
            "groupId": rev_gid,
            "source": "queue",
            "analystVerdict": "TRUE_POSITIVE",
            "score": 2,
            "note": "Ternyata exploit aktif",
            "applyVerdict": true
        }))
        .await;
    ev2.assert_ok();
    assert_eq!(ev2.json()["evaluation"]["isCorrect"], false);
    assert_eq!(ev2.json()["evaluation"]["aiVerdict"], "NEEDS_REVIEW");
    let updated_rev = ev2.json()["snapshot"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["group_id"] == rev_gid)
        .unwrap()
        .clone();
    assert_eq!(updated_rev["verdict"], "TRUE_POSITIVE");

    // Re-evaluating the same group preserves original aiVerdict (still marked as corrected)
    let ev2_edit = app
        .post("/api/triage/evaluations")
        .json(json!({
            "groupId": rev_gid,
            "source": "queue",
            "analystVerdict": "TRUE_POSITIVE",
            "score": 1,
            "note": "Catatan diperbarui",
            "applyVerdict": true
        }))
        .await;
    ev2_edit.assert_ok();
    assert_eq!(ev2_edit.json()["evaluation"]["aiVerdict"], "NEEDS_REVIEW");
    assert_eq!(ev2_edit.json()["evaluation"]["isCorrect"], false);
    assert_eq!(ev2_edit.json()["evaluation"]["score"], 1);

    // 3. Switch Ollama model -> poll new alert -> evaluate second model
    app.post("/api/triage/config")
        .json(json!({ "ollama": { "model": "llama3.1:8b" } }))
        .await
        .assert_ok();
    wazuh
        .set_hits(vec![make_hit(
            "ev-3",
            &format_ms_iso(now_val - 5_000),
            Some("petra"),
            "web-01",
            "31104",
            11,
            "Git probe",
            "/.git/HEAD",
            "198.51.100.77",
            "404",
            "curl/8.0",
            "GET /.git/HEAD",
        )])
        .await;
    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();

    let q_res2 = app.get("/api/triage/queue").await;
    let llama_gid = q_res2.json()["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["ai_model"] == "llama3.1:8b")
        .expect("missing llama3.1:8b group")["group_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let ev3 = app
        .post("/api/triage/evaluations")
        .json(json!({
            "groupId": llama_gid,
            "source": "queue",
            "analystVerdict": "TRUE_POSITIVE",
            "score": 4,
            "applyVerdict": false
        }))
        .await;
    ev3.assert_ok();

    // 4. Inspect aggregated summary, per-model breakdown, and confusion matrix
    let list_res = app.get("/api/triage/evaluations").await;
    list_res.assert_ok();
    let body = list_res.json();
    assert_eq!(body["summary"]["totalEvaluated"], 3);
    assert_eq!(body["summary"]["correctCount"], 2);
    assert_eq!(body["summary"]["incorrectCount"], 1);
    assert_eq!(body["summary"]["falseNegativeCount"], 1);
    assert_eq!(body["confusion"]["tpAsTp"], 2);
    assert_eq!(body["confusion"]["reviewAsTp"], 1);
    let by_model = body["byModel"].as_array().unwrap();
    assert_eq!(by_model.len(), 2);
    let qwen_row = by_model.iter().find(|m| m["model"] == "qwen2.5:7b").unwrap();
    assert_eq!(qwen_row["total"], 2);
    assert_eq!(qwen_row["accuracyPct"], 50.0);
    let llama_row = by_model.iter().find(|m| m["model"] == "llama3.1:8b").unwrap();
    assert_eq!(llama_row["total"], 1);
    assert_eq!(llama_row["accuracyPct"], 100.0);

    // 5. Persistence across restart + delete endpoint
    let reloaded = create_with_data_dir(&dir.path, &[]);
    let rel_list = reloaded.get("/api/triage/evaluations").await;
    rel_list.assert_ok();
    assert_eq!(rel_list.json()["summary"]["totalEvaluated"], 3);

    let del_id = rel_list.json()["items"][0]["id"].as_str().unwrap().to_owned();
    let del_res = reloaded
        .delete(format!("/api/triage/evaluations/{del_id}"))
        .await;
    del_res.assert_ok();
    assert_eq!(del_res.json()["evaluations"]["summary"]["totalEvaluated"], 2);
}

#[laravel::test]
async fn scenario_33_overview_compact_queue_and_lazy_group_detail() {
    let dir = TempDirGuard::new("sc33");
    let app = create_with_data_dir(&dir.path, &[]);
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, _ollama) = start_mock_ollama().await;

    app.post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:7b" }
        }))
        .await
        .assert_ok();

    let now_val = now_ms();
    wazuh
        .set_hits(vec![make_hit(
            "sc33-ev-1",
            &format_ms_iso(now_val - 20_000),
            Some("petra"),
            "web-01",
            "31106",
            12,
            "Env scan",
            "/.env",
            "203.0.113.55",
            "404",
            "sqlmap",
            "GET /.env",
        )])
        .await;

    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();

    let overview = app.get("/api/triage/overview").await;
    overview.assert_ok();
    let ov_json = overview.json();
    assert_eq!(ov_json["ok"], true);
    assert_eq!(ov_json["counts"]["total"], 1);
    assert_eq!(ov_json["counts"]["totalAlerts"], 1);
    assert_eq!(ov_json["batch24hCounts"]["total"], 0);
    assert_eq!(ov_json["historyCount"], 0);
    assert_eq!(ov_json["evaluationsCount"], 0);
    assert!(
        ov_json["tenants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "petra")
    );

    let compact_q = app.get("/api/triage/queue?compact=1").await;
    compact_q.assert_ok();
    let cq_json = compact_q.json();
    let c_groups = cq_json["groups"].as_array().unwrap();
    assert_eq!(c_groups.len(), 1);
    assert_eq!(c_groups[0]["alert_count"], 1);
    assert!(c_groups[0]["alerts"].as_array().unwrap().is_empty());

    let gid = c_groups[0]["group_id"].as_str().unwrap().to_owned();

    let full_q = app.get("/api/triage/queue").await;
    full_q.assert_ok();
    let f_groups = full_q.json()["groups"].as_array().unwrap().clone();
    assert_eq!(f_groups.len(), 1);
    assert_eq!(f_groups[0]["alerts"].as_array().unwrap().len(), 1);

    let detail = app
        .get(format!("/api/triage/groups/{gid}?source=queue"))
        .await;
    detail.assert_ok();
    let d_json = detail.json();
    assert_eq!(d_json["ok"], true);
    assert_eq!(d_json["source"], "queue");
    assert_eq!(d_json["group"]["alert_count"], 1);
    assert_eq!(d_json["group"]["alerts"].as_array().unwrap().len(), 1);

    let missing = app.get("/api/triage/groups/nonexistent-id?source=queue").await;
    missing.assert_status(StatusCode::NOT_FOUND);
}

#[laravel::test]
async fn scenario_34_cancel_active_ai_triage_poll_and_reanalyze() {
    let dir = TempDirGuard::new("sc34");
    let app = create_with_data_dir(&dir.path, &[]);
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    app.post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:7b" }
        }))
        .await
        .assert_ok();

    let now_val = now_ms();
    wazuh
        .set_hits(vec![make_hit(
            "sc34-ev-1",
            &format_ms_iso(now_val - 20_000),
            Some("petra"),
            "web-01",
            "31106",
            12,
            "Env scan",
            "/.env",
            "203.0.113.88",
            "404",
            "sqlmap",
            "GET /.env",
        )])
        .await;

    *ollama.behavior.lock().await = OllamaBehavior::DelayNormal { delay_ms: 5_000 };

    let started_at = std::time::Instant::now();
    let poll_fut = async {
        app.post("/api/triage/worker")
            .json(json!({ "action": "poll_now", "range": "1h" }))
            .await
    };
    let cancel_fut = async {
        for _ in 0..80 {
            let ov = app.get("/api/triage/overview").await;
            if ov.json()["workerStatus"]["running"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        app.post("/api/triage/worker")
            .json(json!({ "action": "cancel" }))
            .await
    };

    let (poll_res, cancel_res) = tokio::join!(poll_fut, cancel_fut);
    let elapsed = started_at.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "Expected poll cancel to abort promptly, took {elapsed:?}"
    );

    cancel_res.assert_ok();
    let c_json = cancel_res.json();
    assert_eq!(c_json["ok"], true);
    assert_eq!(c_json["cancelled"], true);
    assert_eq!(c_json["wasRunning"], true);
    assert_eq!(c_json["snapshot"]["workerStatus"]["running"], false);
    assert_eq!(c_json["snapshot"]["workerStatus"]["phase"], "cancelled");

    poll_res.assert_ok();
    let p_json = poll_res.json();
    assert_eq!(p_json["ok"], true);
    assert_eq!(p_json["aborted"], true);
    assert_eq!(p_json["cancelled"], true);

    let q_after_poll = app.get("/api/triage/queue").await;
    q_after_poll.assert_ok();
    assert!(q_after_poll.json()["groups"].as_array().unwrap().is_empty());

    // Cancel while idle should succeed cleanly with wasRunning: false
    let idle_cancel = app
        .post("/api/triage/worker")
        .json(json!({ "action": "cancel" }))
        .await;
    idle_cancel.assert_ok();
    assert_eq!(idle_cancel.json()["cancelled"], true);
    assert_eq!(idle_cancel.json()["wasRunning"], false);

    // Verify cancelling reanalyze_ai preserves unanalyzed group
    app.post("/api/triage/config")
        .json(json!({ "aiEnabled": false }))
        .await
        .assert_ok();
    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();

    let reanalyze_fut = async {
        app.post("/api/triage/worker")
            .json(json!({ "action": "reanalyze_ai", "source": "queue", "enableAi": true }))
            .await
    };
    let cancel_re_fut = async {
        for _ in 0..80 {
            let ov = app.get("/api/triage/overview").await;
            if ov.json()["workerStatus"]["running"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        app.post("/api/triage/worker")
            .json(json!({ "action": "cancel" }))
            .await
    };
    let (re_res, cancel_re_res) = tokio::join!(reanalyze_fut, cancel_re_fut);
    cancel_re_res.assert_ok();
    re_res.assert_ok();
    assert_eq!(re_res.json()["aborted"], true);
    assert_eq!(re_res.json()["cancelled"], true);

    let q_final = app.get("/api/triage/queue").await;
    q_final.assert_ok();
    let final_groups = q_final.json()["groups"].as_array().unwrap().clone();
    assert_eq!(final_groups.len(), 1);
    assert_eq!(final_groups[0]["unanalyzed"], true);
}

#[laravel::test]
async fn scenario_35_playbook2_prescoring_misp_embedding_dedup_and_recall() {
    use app::services::triage::models::{AgentRef, AlertWrapper, CandidateBucket};
    use app::services::triage::scoring::check_frequency_spike;
    use std::collections::BTreeMap;

    // 1. Verify 7-day baseline frequency spike detection (> 3x 7-day average)
    let mut daily_counts: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut days = BTreeMap::new();
    days.insert("2026-12-01".to_owned(), 2usize);
    days.insert("2026-12-02".to_owned(), 2usize);
    daily_counts.insert("petra|31108|app-01".to_owned(), days);
    let cand_spike = CandidateBucket {
        candidate_id: "c_spike".into(),
        tenant: "petra".into(),
        rule_id: "31108".into(),
        rule_desc: "Anomaly spike".into(),
        rule_groups: vec![],
        decoders: vec![],
        locations: vec![],
        response_bytes: vec![],
        first_seen: None,
        last_seen: None,
        first_seen_ms: None,
        last_seen_ms: None,
        mitre: None,
        max_rule_level: 8,
        normalized_path: String::new(),
        http_statuses: BTreeMap::new(),
        agents: vec![AgentRef {
            id: "01".into(),
            name: "app-01".into(),
        }],
        source_ips: vec![],
        alerts: (0..7)
            .map(|i| AlertWrapper {
                alert_id: format!("sp-{i}"),
                raw_wazuh_alert: json!({}),
            })
            .collect(),
        samples: vec![],
        ip_intel: vec![],
        pre_score: None,
        pre_score_route: None,
        score_signals: vec![],
        lane: None,
        lane_group_key: None,
        rule_counts: BTreeMap::new(),
        unique_values: vec![],
        dpkg_same_hour: vec![],
        ip_also_in_lane4: false,
        misp_match: false,
        misp_details: vec![],
        agent_keys: HashSet::new(),
        ip_keys: HashSet::new(),
        sample_keys: HashSet::new(),
    };
    let spike = check_frequency_spike(
        Some(&daily_counts),
        "petra",
        "31108",
        &cand_spike,
        "2026-12-07",
        3.0,
    );
    assert!(spike.is_some(), "7 hits vs avg 2.0 (> 3.0x) must trigger spike");

    // 2. Spin up mock MISP server
    let misp_app = Router::new()
        .route(
            "/servers/getVersion",
            get(|| async {
                (
                    StatusCode::OK,
                    AxumJson(json!({ "version": "2.4.192", "perm_sync": false })),
                )
            }),
        )
        .route(
            "/attributes/restSearch",
            post(|AxumJson(body): AxumJson<Value>| async move {
                let vals = body
                    .get("value")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut attrs = Vec::new();
                for v in vals {
                    if v.as_str() == Some("45.88.1.9") {
                        attrs.push(json!({
                            "value": "45.88.1.9",
                            "type": "ip-src",
                            "event_id": "9012",
                            "category": "Network activity"
                        }));
                    }
                }
                (
                    StatusCode::OK,
                    AxumJson(json!({ "response": { "Attribute": attrs } })),
                )
            }),
        );
    let misp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let misp_addr = misp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(misp_listener, misp_app).await;
    });
    let misp_url = format!("http://{misp_addr}");

    // 3. Configure Providence with Pre-Scoring + MISP + bge-m3 embedding dedup
    let dir = TempDirGuard::new("sc35");
    let app = create_with_data_dir(&dir.path, &[]);
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let save_res = app
        .post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:7b" },
            "preScoring": {
                "enabled": true,
                "rulesVersion": "v2.0-playbook2",
                "directSelectThreshold": 5,
                "greyZoneMin": 2,
                "criticalAgents": ["app-01"],
                "knownNoiseRuleIds": ["31533"],
                "mispEnabled": true,
                "mispUrl": misp_url,
                "mispApiKey": "secret-misp-key-123",
                "mispAllowSelfSigned": true,
                "embeddingDedupEnabled": true,
                "embeddingModel": "bge-m3",
                "embeddingSimilarityThreshold": 0.90
            }
        }))
        .await;
    save_res.assert_ok();
    let cfg_json = save_res.json()["config"].clone();
    assert_eq!(cfg_json["preScoring"]["enabled"], true);
    assert_eq!(cfg_json["preScoring"]["mispHasApiKey"], true);
    assert!(cfg_json["preScoring"].get("mispApiKey").is_none());

    let disk_cfg = std::fs::read_to_string(dir.path.join("triage_config.json")).unwrap();
    assert!(!disk_cfg.contains("secret-misp-key-123"));
    assert!(disk_cfg.contains("enc:v1:"));

    let misp_test = app
        .post("/api/triage/test-misp")
        .json(json!({}))
        .await;
    misp_test.assert_ok();
    assert_eq!(misp_test.json()["ok"], true);
    assert_eq!(misp_test.json()["version"], "2.4.192");

    // 4. Send 4 alerts covering Direct Select (>=5), Drop (<2), and 2 Grey Zone merged via embedding dedup
    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit(
                "sc35-direct",
                &format_ms_iso(now_val - 40_000),
                Some("petra"),
                "web-01",
                "31106",
                12,
                "Active RCE + MISP C2",
                "/shell.php",
                "45.88.1.9",
                "200",
                "curl/8.0",
                "GET /shell.php from 45.88.1.9",
            ),
            make_hit(
                "sc35-noise",
                &format_ms_iso(now_val - 30_000),
                Some("petra"),
                "web-01",
                "31533",
                7,
                "Known noisy health poll",
                "/health-check",
                "198.51.100.12",
                "200",
                "Mozilla/5.0",
                "GET /health-check",
            ),
            make_hit(
                "sc35-grey-1",
                &format_ms_iso(now_val - 20_000),
                Some("petra"),
                "app-01",
                "31108",
                8,
                "Anomalous access on app-01",
                "/admin/debug",
                "198.51.100.20",
                "403",
                "python-requests/2.31",
                "GET /admin/debug blocked",
            ),
            make_hit(
                "sc35-grey-2",
                &format_ms_iso(now_val - 10_000),
                Some("petra"),
                "app-01",
                "31109",
                8,
                "Anomalous access variant on app-01",
                "/admin/debug2",
                "198.51.100.21",
                "403",
                "python-requests/2.31",
                "GET /admin/debug2 blocked",
            ),
        ])
        .await;

    let poll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll_res.assert_ok();
    let pj = poll_res.json();
    assert_eq!(pj["fetchedCount"], 4);
    assert_eq!(pj["preDirectCount"], 1);
    assert_eq!(pj["preDroppedCount"], 1);
    assert_eq!(pj["embeddingDedupSaved"], 1);

    let reqs = ollama.requests.lock().await;
    assert_eq!(reqs.len(), 1, "Only 1 deduplicated grey-zone batch must reach Ollama /api/chat");
    let chat_req_str = reqs[0].to_string();
    assert!(chat_req_str.contains("pre_score"), "Grey-zone Ollama payload must include pre_score");
    assert!(chat_req_str.contains("score_signals"), "Grey-zone Ollama payload must include score_signals");
    drop(reqs);

    let stats_res = app.get("/api/triage/stats").await;
    stats_res.assert_ok();
    let sj = stats_res.json();
    assert_eq!(sj["summary"]["preDroppedAlerts"], 1);
    let dropped_entries = sj["preDroppedEntries"].as_array().unwrap();
    assert_eq!(dropped_entries.len(), 1);
    assert_eq!(dropped_entries[0]["ruleId"], "31533");
    assert_eq!(dropped_entries[0]["count"], 1);
    assert_eq!(dropped_entries[0]["sampleAgent"], "web-01");
    assert_eq!(dropped_entries[0]["sampleIp"], "198.51.100.12");
    assert_eq!(dropped_entries[0]["sampleCount"], 1);
    assert!(dropped_entries[0].get("sampleAlerts").is_none());

    let drop_key = dropped_entries[0]["key"].as_str().unwrap();
    let drop_detail = app
        .get(format!("/api/triage/prescoring/dropped?key={drop_key}"))
        .await;
    drop_detail.assert_ok();
    let ddj = drop_detail.json();
    assert_eq!(ddj["ok"], true);
    let dd_alerts = ddj["alerts"].as_array().unwrap();
    assert_eq!(dd_alerts.len(), 1);
    assert_eq!(dd_alerts[0]["alert_id"], "sc35-noise");
    assert_eq!(dd_alerts[0]["raw_wazuh_alert"]["rule"]["id"], "31533");

    assert_eq!(sj["summary"]["embeddingDedupSavedTotal"], 1);
    let dedup_entries = sj["embeddingDedupEntries"].as_array().unwrap();
    assert_eq!(dedup_entries.len(), 1);
    assert_eq!(dedup_entries[0]["representativeRuleId"], "31108");
    assert_eq!(dedup_entries[0]["mergedRuleId"], "31109");
    assert_eq!(dedup_entries[0]["mergedCandidates"], 1);
    assert_eq!(dedup_entries[0]["mergedAlerts"], 1);
    assert!(dedup_entries[0]["similarity"].as_f64().unwrap() >= 0.99);
    assert_eq!(dedup_entries[0]["sampleCount"], 2);
    assert!(dedup_entries[0].get("sampleAlerts").is_none());

    let dedup_key = dedup_entries[0]["key"].as_str().unwrap();
    let dedup_detail = app
        .get(format!("/api/triage/prescoring/dedup?key={dedup_key}"))
        .await;
    dedup_detail.assert_ok();
    let dded = dedup_detail.json();
    assert_eq!(dded["ok"], true);
    let dded_alerts = dded["alerts"].as_array().unwrap();
    assert_eq!(dded_alerts.len(), 2);
    let dded_ids: Vec<&str> = dded_alerts
        .iter()
        .filter_map(|a| a["alert_id"].as_str())
        .collect();
    assert!(dded_ids.contains(&"sc35-grey-2"));
    assert!(dded_ids.contains(&"sc35-grey-1"));

    let missing_dedup = app
        .get("/api/triage/prescoring/dedup?key=nonexistent")
        .await;
    assert_eq!(missing_dedup.status().as_u16(), 404);

    let q_res = app.get("/api/triage/queue").await;
    q_res.assert_ok();
    let groups = q_res.json()["groups"].as_array().unwrap().clone();
    // 1 direct-select group + 1 deduplicated grey-zone group (noise dropped)
    assert_eq!(groups.len(), 2);
    let direct_grp = groups
        .iter()
        .find(|g| g["pre_score_route"] == "direct_select")
        .expect("missing direct_select group");
    assert_eq!(direct_grp["verdict"], "TRUE_POSITIVE");
    assert_eq!(direct_grp["pre_score"], 6);
    assert_eq!(direct_grp["ai_model"], "rule-engine:v2.0-playbook2");
    assert_eq!(direct_grp["rules_version"], "v2.0-playbook2");

    let grey_grp = groups
        .iter()
        .find(|g| g["pre_score_route"] == "grey_zone")
        .expect("missing grey_zone group");
    assert_eq!(grey_grp["pre_score"], 2);
    assert_eq!(grey_grp["alert_count"], 2);

    // 5. Evaluate verdicts & check Recall % KPI
    let gid1 = direct_grp["group_id"].as_str().unwrap().to_owned();
    let gid2 = grey_grp["group_id"].as_str().unwrap().to_owned();
    app.post("/api/triage/evaluations")
        .json(json!({
            "groupId": gid1,
            "source": "queue",
            "analystVerdict": "TRUE_POSITIVE",
            "score": 5,
            "applyVerdict": false
        }))
        .await
        .assert_ok();
    app.post("/api/triage/evaluations")
        .json(json!({
            "groupId": gid2,
            "source": "queue",
            "analystVerdict": "TRUE_POSITIVE",
            "score": 3,
            "applyVerdict": false
        }))
        .await
        .assert_ok();

    let eval_res = app.get("/api/triage/evaluations").await;
    eval_res.assert_ok();
    let ev_json = eval_res.json();
    // Both actual TP; direct_grp is TP/TP, grey_grp is NEEDS_REVIEW/TP => strict TP recall = 50.0%, escalation recall = 100.0%
    assert_eq!(ev_json["summary"]["tpRecallPct"], 50.0);
    assert_eq!(ev_json["summary"]["escalationRecallPct"], 100.0);
    assert_eq!(ev_json["summary"]["falseNegativeCount"], 1);
}

#[laravel::test]
async fn scenario_36_neuropetra_ip_risk_score_prescoring_replaces_misp() {
    let dir = TempDirGuard::new("sc36");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let sidecar_router = Router::new().route(
        "/ip-intel",
        get(
            |Query(params): Query<std::collections::HashMap<String, String>>| async move {
                let ips_param = params.get("ips").cloned().unwrap_or_default();
                let mut cached = serde_json::Map::new();
                for ip in ips_param
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if ip == "203.0.113.88" {
                        cached.insert(
                            ip.to_owned(),
                            json!({
                                "risk_score": 82,
                                "abuse_score": 95,
                                "country_code": "RU"
                            }),
                        );
                    } else if ip == "198.51.100.49" {
                        cached.insert(
                            ip.to_owned(),
                            json!({
                                "risk_score": 49,
                                "abuse_score": 100,
                                "country_code": "SG"
                            }),
                        );
                    } else if ip == "198.51.100.10" {
                        cached.insert(
                            ip.to_owned(),
                            json!({
                                "risk_score": 12,
                                "country_code": "US"
                            }),
                        );
                    }
                }
                (
                    StatusCode::OK,
                    AxumJson(json!({
                        "status": "ok",
                        "connected": true,
                        "cached": cached
                    })),
                )
            },
        ),
    );
    let sidecar_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sidecar_addr = sidecar_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(sidecar_listener, sidecar_router).await;
    });
    let sidecar_url = format!("http://{sidecar_addr}");

    let app = create_with_data_dir(&dir.path, &[]);
    let save_res = app
        .post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:7b" },
            "ipIntel": {
                "enabled": true,
                "mode": "sidecar",
                "sidecarUrl": sidecar_url,
                "queryTimeoutSec": 5,
                "cacheTtlSec": 300
            },
            "preScoring": {
                "enabled": true,
                "mispEnabled": false,
                "directSelectThreshold": 5,
                "greyZoneMin": 2,
                "weightIocMatch": 3,
                "weightIpSuspicious": 2,
                "ipIntelHighThreshold": 75,
                "ipIntelSuspiciousThreshold": 40
            }
        }))
        .await;
    save_res.assert_ok();

    let cfg_res = app.get("/api/triage/config").await;
    cfg_res.assert_ok();
    let ps_cfg = &cfg_res.json()["config"]["preScoring"];
    assert_eq!(ps_cfg["mispEnabled"], false);
    assert_eq!(ps_cfg["weightIpSuspicious"], 2);
    assert_eq!(ps_cfg["ipIntelHighThreshold"], 75);
    assert_eq!(ps_cfg["ipIntelSuspiciousThreshold"], 40);

    let now_val = now_ms();
    let mut hit_high = make_hit(
        "sc36-high",
        &format_ms_iso(now_val - 30_000),
        Some("sgu"),
        "web-01",
        "31108",
        8,
        "Exploit attempt from high risk IP",
        "/wp-login.php",
        "203.0.113.88",
        "200",
        "curl/8.0",
        "POST /wp-login.php",
    );
    hit_high["_source"]["rule"]
        .as_object_mut()
        .unwrap()
        .insert("mitre".into(), json!({ "id": ["T1190"] }));

    wazuh
        .set_hits(vec![
            hit_high,
            make_hit(
                "sc36-susp",
                &format_ms_iso(now_val - 20_000),
                Some("sgu"),
                "web-01",
                "31510",
                8,
                "Brute Force on WP Login",
                "/wp-login.php",
                "198.51.100.49",
                "200",
                "python-requests/2.31",
                "POST /wp-login.php",
            ),
            make_hit(
                "sc36-low",
                &format_ms_iso(now_val - 10_000),
                Some("sgu"),
                "web-01",
                "31101",
                7,
                "Benign 400 error",
                "/api/public/ping",
                "198.51.100.10",
                "400",
                "Mozilla/5.0",
                "GET /api/public/ping 400",
            ),
        ])
        .await;

    let poll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll_res.assert_ok();
    let pj = poll_res.json();
    assert_eq!(pj["preDirectCount"], 1);
    assert_eq!(pj["preDroppedCount"], 1);

    let reqs = ollama.requests.lock().await;
    assert_eq!(reqs.len(), 1, "Only the Suspicious grey-zone IP alert should reach Ollama");
    let chat_req_str = reqs[0].to_string();
    assert!(chat_req_str.contains("ip_intel_suspicious"));
    drop(reqs);

    let q_res = app.get("/api/triage/queue").await;
    q_res.assert_ok();
    let groups = q_res.json()["groups"].as_array().unwrap().clone();
    assert_eq!(groups.len(), 2);

    let direct_grp = groups
        .iter()
        .find(|g| g["pre_score_route"] == "direct_select")
        .expect("missing direct_select group");
    assert_eq!(direct_grp["pre_score"], 5);
    let direct_sigs = direct_grp["score_signals"].as_array().unwrap();
    let direct_ioc = direct_sigs
        .iter()
        .find(|s| s["code"] == "ioc_match")
        .expect("missing ioc_match signal on direct_select group");
    let direct_detail = direct_ioc["detail"].as_str().unwrap();
    assert!(direct_detail.contains("Neuropetra:203.0.113.88"));
    assert!(direct_detail.contains("risk 82"));

    let grey_grp = groups
        .iter()
        .find(|g| g["pre_score_route"] == "grey_zone")
        .expect("missing grey_zone group");
    assert_eq!(grey_grp["pre_score"], 2);
    let grey_sigs = grey_grp["score_signals"].as_array().unwrap();
    let susp_sig = grey_sigs
        .iter()
        .find(|s| s["code"] == "ip_intel_suspicious")
        .expect("missing ip_intel_suspicious signal on grey_zone group");
    let susp_detail = susp_sig["detail"].as_str().unwrap();
    assert!(susp_detail.contains("Neuropetra:198.51.100.49"));
    assert!(susp_detail.contains("risk 49"));
}

#[laravel::test]
async fn scenario_37_lane_routing_aggregation_correlations_and_daily_stats() {
    let dir = TempDirGuard::new("sc37");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;

    // Dedicated mock Ollama returning FALSE_POSITIVE for Jalur 1 (to verify Jalur 1 TRUE_POSITIVE guard)
    // and capturing candidate payloads for correlation assertions.
    let recorded_chats: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let chats_ref = Arc::clone(&recorded_chats);
    let ollama_router = Router::new()
        .route(
            "/api/tags",
            get(|| async { AxumJson(json!({ "models": [{ "name": "qwen2.5:7b" }] })) }),
        )
        .route(
            "/api/chat",
            post(
                |State(chats): State<Arc<Mutex<Vec<Value>>>>, body: AxumJson<Value>| async move {
                    chats.lock().await.push(body.0.clone());
                    let user_msg = body
                        .0
                        .get("messages")
                        .and_then(Value::as_array)
                        .and_then(|arr| {
                            arr.iter()
                                .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
                        })
                        .and_then(|m| m.get("content"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let json_slice = user_msg
                        .rsplit_once("\nKandidat batch:\n")
                        .map(|(_, s)| s)
                        .unwrap_or("[]");
                    let cands: Vec<Value> = serde_json::from_str(json_slice).unwrap_or_default();
                    let results: Vec<Value> = cands
                        .iter()
                        .map(|c| {
                            let cid = c["candidate_id"].as_str().unwrap_or("c1");
                            let jalur = c["jalur"].as_i64().unwrap_or(4);
                            let verdict = if jalur == 1 {
                                "FALSE_POSITIVE"
                            } else {
                                "NEEDS_REVIEW"
                            };
                            json!({
                                "candidate_id": cid,
                                "verdict": verdict,
                                "group_key": format!("k-{cid}"),
                                "incident_title": format!("Konteks LLM Jalur {jalur}"),
                                "ai_reasoning": format!("Ringkasan konteks LLM untuk jalur {jalur}.")
                            })
                        })
                        .collect();
                    let content = json!({ "results": results }).to_string();
                    AxumJson(json!({ "message": { "role": "assistant", "content": content } }))
                },
            ),
        )
        .with_state(chats_ref);
    let ollama_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ollama_addr = ollama_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(ollama_listener, ollama_router).await;
    });
    let ollama_url = format!("http://{ollama_addr}");

    // Mock Neuropetra sidecar: 203.0.113.77 (risk 85 -> auto-pass), 198.51.100.55 (risk 10 -> stays LLM)
    let sidecar_router = Router::new().route(
        "/ip-intel",
        get(
            |Query(params): Query<std::collections::HashMap<String, String>>| async move {
                let ips_param = params.get("ips").cloned().unwrap_or_default();
                let mut cached = serde_json::Map::new();
                for ip in ips_param
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if ip == "203.0.113.77" {
                        cached.insert(
                            ip.to_owned(),
                            json!({ "risk_score": 85, "abuse_score": 90, "country_code": "RU" }),
                        );
                    } else if ip == "198.51.100.55" {
                        cached.insert(
                            ip.to_owned(),
                            json!({ "risk_score": 10, "country_code": "ID" }),
                        );
                    }
                }
                (
                    StatusCode::OK,
                    AxumJson(json!({ "status": "ok", "connected": true, "cached": cached })),
                )
            },
        ),
    );
    let sidecar_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sidecar_addr = sidecar_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(sidecar_listener, sidecar_router).await;
    });
    let sidecar_url = format!("http://{sidecar_addr}");

    let app = create_with_data_dir(&dir.path, &[]);
    let save_res = app
        .post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:7b" },
            "ipIntel": {
                "enabled": true,
                "mode": "sidecar",
                "sidecarUrl": sidecar_url,
                "queryTimeoutSec": 5
            },
            "preScoring": {
                "enabled": false,
                "ipIntelHighThreshold": 75
            },
            "laneRouting": {
                "enabled": true,
                "officialNoiseRuleIds": ["31533", "2902", "23506"],
                "alwaysReportRuleIds": ["100023"],
                "approvedBy": "soc-lead",
                "neuropetraAutoPass": true,
                "tzOffsetMinutes": 420
            }
        }))
        .await;
    save_res.assert_ok();
    let save_json = save_res.json();
    let lr_cfg = &save_json["config"]["laneRouting"];
    assert_eq!(lr_cfg["enabled"], true);
    assert_eq!(lr_cfg["approvedBy"], "soc-lead");
    assert!(lr_cfg["approvedAt"].as_str().is_some_and(|s| !s.is_empty()));
    // Overrides saved in POST /api/triage/config take effect cleanly (not hardcoded)
    assert_eq!(
        lr_cfg["officialNoiseRuleIds"],
        json!(["31533", "2902", "23506"])
    );
    assert_eq!(lr_cfg["alwaysReportRuleIds"], json!(["100023"]));

    // Finalized approver defaults are exposed via GET /api/triage/config (`config.laneRoutingDefaults`)
    let cfg_get = app.get("/api/triage/config").await;
    cfg_get.assert_ok();
    let cfg_get_json = cfg_get.json();
    let defs = &cfg_get_json["config"]["laneRoutingDefaults"];
    let has_id = |arr_key: &str, id: &str| {
        defs[arr_key]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v == id))
    };
    assert!(has_id("divertVulnRuleIds", "23504"));
    assert!(has_id("divertVulnRuleIds", "19004"));
    assert!(!has_id("divertVulnRuleIds", "23506"));
    assert!(has_id("divertAgentHealthRuleIds", "30104"));
    assert!(has_id("divertAgentHealthRuleIds", "30119"));
    assert!(has_id("divertAgentHealthRuleIds", "30120"));
    assert!(has_id("divertAgentHealthRuleIds", "404"));
    assert!(has_id("divertAgentHealthRuleIds", "424"));
    assert!(!has_id("divertAgentHealthRuleIds", "204"));
    assert!(!has_id("divertAgentHealthRuleIds", "233"));
    assert!(has_id("officialNoiseRuleIds", "100024"));
    assert!(has_id("officialNoiseRuleIds", "2902"));
    assert!(has_id("alwaysReportRuleIds", "513"));
    assert!(has_id("alwaysReportRuleIds", "518"));
    assert!(has_id("alwaysReportRuleIds", "521"));
    assert!(has_id("alwaysReportRuleIds", "99902"));

    // Keep all 17 alerts strictly inside one 15m, 1h, and local-day bucket within the 1h poll window.
    let now_val = now_ms();
    let base_ms = ((now_val - 1_200_000) / 900_000) * 900_000 + 60_000;
    let ts_at = |offset_sec: i64| format_ms_iso(base_ms + offset_sec * 1_000);

    let mut syscheck1 = make_hit(
        "sc37-l3-1",
        &ts_at(10),
        Some("pradita"),
        "server-lppm.pradita.ac.id",
        "550",
        7,
        "Integrity checksum changed",
        "",
        "",
        "",
        "",
        "Integrity checksum changed for: '/usr/bin/curl'",
    );
    syscheck1["_source"]
        .as_object_mut()
        .unwrap()
        .insert("syscheck".into(), json!({ "path": "/usr/bin/curl" }));

    let mut syscheck2 = make_hit(
        "sc37-l3-2",
        &ts_at(11),
        Some("pradita"),
        "server-lppm.pradita.ac.id",
        "550",
        7,
        "Integrity checksum changed",
        "",
        "",
        "",
        "",
        "Integrity checksum changed for: '/etc/nginx/nginx.conf'",
    );
    syscheck2["_source"]
        .as_object_mut()
        .unwrap()
        .insert("syscheck".into(), json!({ "path": "/etc/nginx/nginx.conf" }));

    let syscheck3 = make_hit(
        "sc37-l3-3",
        &ts_at(12),
        Some("pradita"),
        "server-lppm.pradita.ac.id",
        "553",
        7,
        "File deleted",
        "",
        "",
        "",
        "",
        "File '/etc/nginx/nginx.conf.bak' was deleted",
    );

    // dpkg alert 2902 is in officialNoiseRuleIds, yet Pass 0 still correlates it to Jalur 3!
    let dpkg_hit = make_hit(
        "sc37-dpkg-1",
        &ts_at(13),
        Some("pradita"),
        "server-lppm.pradita.ac.id",
        "2902",
        7,
        "Dpkg status installed package",
        "",
        "",
        "",
        "",
        "2026-12-08 03:02:10 status installed curl:amd64 8.5.0-2ubuntu10.7",
    );

    wazuh
        .set_hits(vec![
            // Dialihkan A (3 alerts -> 1 group)
            make_hit(
                "sc37-diva-1",
                &ts_at(1),
                Some("petra"),
                "web-01",
                "23504",
                7,
                "CVE-2026-100034 affects linux-image",
                "",
                "",
                "",
                "",
                "Vulnerability CVE-2026-100034 detected",
            ),
            make_hit(
                "sc37-diva-2",
                &ts_at(2),
                Some("petra"),
                "web-01",
                "23504",
                7,
                "CVE-2026-100034 affects linux-image",
                "",
                "",
                "",
                "",
                "Vulnerability CVE-2026-100034 detected",
            ),
            make_hit(
                "sc37-diva-3",
                &ts_at(3),
                Some("petra"),
                "web-01",
                "23505",
                10,
                "CVE-2026-22222 affects openssl",
                "",
                "",
                "",
                "",
                "Vulnerability CVE-2026-22222 detected",
            ),
            // Dialihkan B (2 alerts -> 1 group)
            make_hit(
                "sc37-divb-1",
                &ts_at(4),
                Some("petra"),
                "web-01",
                "202",
                7,
                "Agent event queue is 90% full",
                "",
                "",
                "",
                "",
                "wazuh-agentd: queue 90% full",
            ),
            make_hit(
                "sc37-divb-2",
                &ts_at(5),
                Some("petra"),
                "web-01",
                "203",
                7,
                "Agent event queue is flooded",
                "",
                "",
                "",
                "",
                "wazuh-agentd: queue flooded",
            ),
            // Jalur 1: Lv 13 rule 23506 (even though listed in officialNoiseRuleIds -> NEVER filtered!)
            make_hit(
                "sc37-l1-1",
                &ts_at(6),
                Some("petra"),
                "web-01",
                "23506",
                13,
                "Critical kernel exploit CVE-2026-143211",
                "",
                "198.51.100.90",
                "",
                "",
                "Kernel vulnerability exploitation detected",
            ),
            make_hit(
                "sc37-l1-2",
                &ts_at(7),
                Some("petra"),
                "web-01",
                "23506",
                13,
                "Critical kernel exploit CVE-2026-143211",
                "",
                "198.51.100.90",
                "",
                "",
                "Kernel vulnerability exploitation detected 2",
            ),
            // Jalur 2: 2 x rule 31151 from 198.51.100.55 + 1 x rule 31533 (official noise)
            make_hit(
                "sc37-l2-1",
                &ts_at(8),
                Some("sgu"),
                "web-01",
                "31151",
                7,
                "Multiple web server 400 errors",
                "/admin/a",
                "198.51.100.55",
                "400",
                "python-requests/2.31",
                "GET /admin/a 400",
            ),
            make_hit(
                "sc37-l2-2",
                &ts_at(9),
                Some("sgu"),
                "web-01",
                "31151",
                7,
                "Multiple web server 400 errors",
                "/admin/b",
                "198.51.100.55",
                "400",
                "python-requests/2.31",
                "GET /admin/b 400",
            ),
            make_hit(
                "sc37-l2-noise",
                &ts_at(10),
                Some("sgu"),
                "web-01",
                "31533",
                7,
                "Noisy high POST request rule",
                "/api/ping",
                "198.51.100.12",
                "200",
                "Mozilla/5.0",
                "POST /api/ping 200",
            ),
            // Jalur 3 + dpkg 2902
            syscheck1,
            syscheck2,
            syscheck3,
            dpkg_hit,
            // Jalur 4: 31103 (LLM, shares 198.51.100.55 with Jalur 2), 100023 (always-report auto-pass), 31510 (Neuropetra high risk auto-pass)
            make_hit(
                "sc37-l4-llm",
                &ts_at(14),
                Some("sgu"),
                "web-01",
                "31103",
                8,
                "SQL injection attempt",
                "/search?q=1'+OR+1=1",
                "198.51.100.55",
                "403",
                "sqlmap/1.7",
                "GET /search?q=1'+OR+1=1 403",
            ),
            make_hit(
                "sc37-l4-always",
                &ts_at(15),
                Some("petra"),
                "app-02",
                "100023",
                8,
                "Mandatory always-report web shell signal",
                "/uploads/shell.php",
                "198.51.100.70",
                "200",
                "curl/8.0",
                "POST /uploads/shell.php",
            ),
            make_hit(
                "sc37-l4-neuro",
                &ts_at(16),
                Some("petra"),
                "app-02",
                "31510",
                8,
                "High risk IP web probe",
                "/wp-login.php",
                "203.0.113.77",
                "200",
                "python-requests/2.31",
                "POST /wp-login.php 200",
            ),
        ])
        .await;

    let poll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll_res.assert_ok();
    let pj = poll_res.json();
    assert_eq!(pj["fetchedCount"], 17);
    // Excluded as official medium noise: sc37-l2-noise (31533) + sc37-dpkg-1 (2902) = 2; High rule 23506 NOT filtered!
    assert_eq!(pj["excludedCount"], 2);
    // Auto-passed medium groups: 100023 + 31510 (2 alerts)
    assert_eq!(pj["preDirectCount"], 2);

    let ws = &pj["snapshot"]["workerStatus"];
    assert_eq!(ws["laneRoutingActive"], true);
    assert_eq!(ws["lastBatchCount"], 17);
    assert_eq!(ws["skippedSeenCount"], 0);
    assert_eq!(ws["lastExcludedCount"], 2);
    assert_eq!(ws["divertedACount"], 3);
    assert_eq!(ws["divertedBCount"], 2);
    assert_eq!(ws["lane1Count"], 2);
    assert_eq!(ws["lane2Count"], 2);
    assert_eq!(ws["lane3Count"], 3);
    assert_eq!(ws["lane4Count"], 3);
    assert_eq!(ws["laneGroupsCount"], 6);
    assert_eq!(
        ws["skippedSeenCount"].as_u64().unwrap()
            + ws["lastExcludedCount"].as_u64().unwrap()
            + ws["divertedACount"].as_u64().unwrap()
            + ws["divertedBCount"].as_u64().unwrap()
            + ws["lane1Count"].as_u64().unwrap()
            + ws["lane2Count"].as_u64().unwrap()
            + ws["lane3Count"].as_u64().unwrap()
            + ws["lane4Count"].as_u64().unwrap(),
        ws["lastBatchCount"].as_u64().unwrap()
    );

    // Check Ollama prompt payloads received cross-lane and dpkg correlations
    let chats = recorded_chats.lock().await;
    let combined_prompts: String = chats
        .iter()
        .filter_map(|c| c.pointer("/messages/1/content").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        combined_prompts.contains(r#""ip_juga_di_jalur_4":true"#),
        "Jalur 2 candidate must include ip_juga_di_jalur_4:true when IP appears in Jalur 4 within 24h"
    );
    assert!(
        combined_prompts.contains("curl 8.5.0-2ubuntu10.7"),
        "Jalur 3 candidate must include correlated dpkg package installed in same hour"
    );
    drop(chats);

    // Verify Queue groups: 6 groups total (lane_1, lane_2, lane_3, lane_4 llm, lane_4 always-report, lane_4 neuropetra)
    let q_res = app.get("/api/triage/queue").await;
    q_res.assert_ok();
    let groups = q_res.json()["groups"].as_array().unwrap().clone();
    assert_eq!(groups.len(), 6);

    let l1 = groups
        .iter()
        .find(|g| g["lane"] == "lane_1")
        .expect("missing Jalur 1 group");
    assert_eq!(l1["alert_count"], 2);
    assert_eq!(
        l1["verdict"], "TRUE_POSITIVE",
        "Jalur 1 must remain TRUE_POSITIVE even when LLM returned FALSE_POSITIVE"
    );
    assert!(
        l1["ai_reasoning"].as_str().unwrap().contains("Konteks")
            || l1["ai_reasoning"].as_str().unwrap().contains("jalur 1")
    );

    let l2 = groups
        .iter()
        .find(|g| g["lane"] == "lane_2")
        .expect("missing Jalur 2 group");
    assert_eq!(l2["alert_count"], 2);
    assert_eq!(l2["ip_also_in_lane4"], true);

    let l3 = groups
        .iter()
        .find(|g| g["lane"] == "lane_3")
        .expect("missing Jalur 3 group");
    assert_eq!(l3["alert_count"], 3);
    assert_eq!(l3["rule_counts"]["550"], 2);
    assert_eq!(l3["rule_counts"]["553"], 1);
    let uvals = l3["unique_values"].as_array().unwrap();
    assert!(uvals.iter().any(|v| v == "/usr/bin/curl"));
    assert!(uvals.iter().any(|v| v == "/etc/nginx/nginx.conf"));
    let dpkgs = l3["dpkg_same_hour"].as_array().unwrap();
    assert!(dpkgs.iter().any(|p| p == "curl 8.5.0-2ubuntu10.7"));

    let auto_pass_groups: Vec<&Value> = groups
        .iter()
        .filter(|g| g["pre_score_route"] == "lane_auto_pass")
        .collect();
    assert_eq!(auto_pass_groups.len(), 2);
    assert!(auto_pass_groups.iter().all(|g| g["verdict"] == "TRUE_POSITIVE"));

    // Verify stats: diverted A/B queues + daily lane GPU-load stats + conservation of alerts (sum == 17)
    let stats_res = app.get("/api/triage/stats").await;
    stats_res.assert_ok();
    let sj = stats_res.json();
    assert_eq!(sj["laneRoutingEnabled"], true);

    let div_a = sj["divertedVulnGroups"].as_array().unwrap();
    assert_eq!(div_a.len(), 1);
    assert_eq!(div_a[0]["alertCount"], 3);
    assert_eq!(div_a[0]["ruleCounts"]["23504"], 2);
    assert_eq!(div_a[0]["ruleCounts"]["23505"], 1);
    let diva_key = div_a[0]["key"].as_str().unwrap();

    let div_b = sj["divertedAgentHealthGroups"].as_array().unwrap();
    assert_eq!(div_b.len(), 1);
    assert_eq!(div_b[0]["alertCount"], 2);
    assert_eq!(div_b[0]["ruleCounts"]["202"], 1);
    assert_eq!(div_b[0]["ruleCounts"]["203"], 1);

    let daily = sj["laneDailyStats"].as_array().unwrap();
    assert_eq!(daily.len(), 1);
    let d0 = &daily[0];
    let total_lane_alerts: u64 = d0["alertsByLane"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(Value::as_u64)
        .sum();
    assert_eq!(total_lane_alerts, 17, "Conservation: every level 7+ alert enters exactly one lane");
    assert_eq!(d0["noiseFilteredAlerts"], 2);
    assert_eq!(d0["autoPassedGroups"], 2);
    assert_eq!(d0["llmEvaluatedGroups"], 4);

    // Verify diverted detail and export endpoints
    let div_detail = app
        .get(format!("/api/triage/lanes/diverted?lane=diverted_a&key={diva_key}"))
        .await;
    div_detail.assert_ok();
    assert_eq!(div_detail.json()["alerts"].as_array().unwrap().len(), 3);

    let export_res = app.get("/api/triage/lanes/export?lane=diverted_b").await;
    export_res.assert_ok();
    let ej = export_res.json();
    assert_eq!(ej["ok"], true);
    assert_eq!(ej["agentHealthNotificationCount"], 1);
    assert_eq!(ej["vulnerabilityReportCount"], 0);

    // Re-poll same window: all 17 re-fetched alerts are accounted in skippedSeenCount with 0 duplicates added.
    let repoll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    repoll_res.assert_ok();
    let rj = repoll_res.json();
    let ws2 = &rj["snapshot"]["workerStatus"];
    assert_eq!(ws2["lastBatchCount"], 17);
    assert_eq!(ws2["skippedSeenCount"], 17);
    assert_eq!(ws2["lastExcludedCount"], 0);
    assert_eq!(ws2["divertedACount"], 0);
    assert_eq!(ws2["divertedBCount"], 0);
    assert_eq!(ws2["laneGroupsCount"], 0);
    assert_eq!(rj["snapshot"]["groups"].as_array().unwrap().len(), 6);
}

#[laravel::test]
async fn scenario_38_ollama_vm_crash_circuit_breaker_and_vram_safety() {
    let dir = TempDirGuard::new("s38");
    let (wazuh_url, wazuh) = start_mock_wazuh().await;
    let (ollama_url, ollama) = start_mock_ollama().await;

    let app = create_with_data_dir(&dir.path, &[]);

    // Phase A: verify /api/embed unloads VRAM cleanly via keep_alive: 0
    app.post("/api/triage/config")
        .json(json!({
            "aiEnabled": true,
            "wazuh": { "url": wazuh_url, "allowSelfSigned": true },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:7b", "microBatchSize": 3 },
            "preScoring": {
                "enabled": false,
                "embeddingDedupEnabled": true,
                "embeddingModel": "bge-m3"
            },
            "laneRouting": { "enabled": false }
        }))
        .await
        .assert_ok();

    let now_val = now_ms();
    wazuh
        .set_hits(vec![
            make_hit(
                "emb-1",
                &format_ms_iso(now_val - 40_000),
                Some("petra"),
                "p1",
                "31103",
                7,
                "Distinct_topic_a alert",
                "/distinct_a",
                "10.10.1.1",
                "404",
                "curl",
                "distinct_topic_a",
            ),
            make_hit(
                "emb-2",
                &format_ms_iso(now_val - 39_000),
                Some("petra"),
                "p2",
                "31104",
                7,
                "Distinct_topic_b alert",
                "/distinct_b",
                "10.10.1.2",
                "404",
                "curl",
                "distinct_topic_b",
            ),
        ])
        .await;
    app.post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await
        .assert_ok();
    {
        let embeds = ollama.embed_requests.lock().await;
        assert_eq!(embeds.len(), 1);
        assert_eq!(embeds[0]["keep_alive"], 0);
    }

    // Phase B: 12 distinct candidates across 2 tenants (micro_batch_size=3 -> 4 chunks).
    // Chunk 1 succeeds; Chunk 2 fails with CUDA OOM + retry fails -> circuit breaker trips!
    app.post("/api/triage/purge").json(json!({})).await.assert_ok();
    app.post("/api/triage/config")
        .json(json!({
            "preScoring": {
                "enabled": false,
                "embeddingDedupEnabled": false
            },
            "laneRouting": { "enabled": false }
        }))
        .await
        .assert_ok();

    let mut hits = Vec::new();
    for i in 0..6 {
        hits.push(make_hit(
            &format!("vm-petra-{i}"),
            &format_ms_iso(now_val - 30_000 + (i as i64) * 1_000),
            Some("petra"),
            &format!("petra-web-{i}"),
            &format!("3110{}", 1 + i),
            8,
            &format!("Petra Probe {i}"),
            &format!("/probe-p-{i}"),
            &format!("198.51.10.{}", 10 + i),
            "404",
            "curl/8.0",
            &format!("GET /probe-p-{i}"),
        ));
    }
    for i in 0..6 {
        hits.push(make_hit(
            &format!("vm-sgu-{i}"),
            &format_ms_iso(now_val - 20_000 + (i as i64) * 1_000),
            Some("sgu"),
            &format!("sgu-web-{i}"),
            &format!("3120{}", 1 + i),
            8,
            &format!("Sgu Probe {i}"),
            &format!("/probe-s-{i}"),
            &format!("198.51.20.{}", 10 + i),
            "403",
            "python-requests",
            &format!("GET /probe-s-{i}"),
        ));
    }
    wazuh.set_hits(hits).await;

    ollama.requests.lock().await.clear();
    ollama
        .set_behavior(OllamaBehavior::OkOnceThenVmCrash { remaining_ok: 1 })
        .await;

    let poll_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll_res.assert_ok();
    let pj = poll_res.json();
    let snap = &pj["snapshot"];
    let groups = snap["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 12, "All 12 candidates must be preserved without data loss");

    let unanalyzed_cnt = groups
        .iter()
        .filter(|g| g["unanalyzed"] == true)
        .count();
    let analyzed_cnt = groups
        .iter()
        .filter(|g| g["unanalyzed"] == false)
        .count();
    assert_eq!(analyzed_cnt, 3, "First batch (3 groups) already analyzed before crash");
    assert_eq!(unanalyzed_cnt, 9, "Remaining 9 groups safely saved as Unanalyzed");
    assert_eq!(snap["unanalyzedCount"], 9);

    let ws = &snap["workerStatus"];
    assert_eq!(ws["running"], false);
    assert!(
        ws["lastError"]
            .as_str()
            .is_some_and(|e| e.contains("Ollama/GPU tidak merespons")),
        "workerStatus.lastError must surface the Ollama/GPU crash"
    );

    // Circuit breaker must prevent split-storm or hammering chunks 3 & 4:
    // Chunk 1 (1 req ok) + Chunk 2 (1 initial + 1 retry) = at most 3 /api/chat calls.
    let chat_calls = ollama.requests.lock().await.len();
    assert!(
        chat_calls <= 3,
        "Expected <= 3 /api/chat calls with circuit breaker, got {chat_calls}"
    );

    // Phase C: VM recovers -> Re-analyze AI completes all remaining 9 groups and clears lastError.
    ollama.set_behavior(OllamaBehavior::Normal).await;
    let re_res = app
        .post("/api/triage/worker")
        .json(json!({ "action": "reanalyze_ai", "source": "queue" }))
        .await;
    re_res.assert_ok();
    let rj = re_res.json();
    assert_eq!(rj["snapshot"]["unanalyzedCount"], 0);
    assert!(rj["snapshot"]["workerStatus"]["lastError"].is_null());
}

#[laravel::test]
async fn scenario_39_manual_verdict_override_queue_and_batch24h() {
    let dir = TempDirGuard::new("s39");
    let (wazuh_url, wazuh_state) = start_mock_wazuh().await;
    let (ollama_url, _ollama_state) = start_mock_ollama().await;

    let ts = format_ms_iso(now_ms() - 60_000);
    wazuh_state
        .set_hits(vec![
            make_hit(
                "s39-1",
                &ts,
                Some("petra"),
                "web-petra",
                "31151",
                10,
                "Web scan alpha",
                "/wp-admin",
                "198.51.100.11",
                "404",
                "curl/8.0",
                "scan",
            ),
            make_hit(
                "s39-2",
                &ts,
                Some("sgu"),
                "web-sgu",
                "31510",
                8,
                "Login brute beta",
                "/wp-login.php",
                "198.51.100.12",
                "200",
                "Mozilla/5.0",
                "login",
            ),
        ])
        .await;

    let app = create_with_data_dir(&dir.path, &[]);
    configure_app_mocks(&app, &wazuh_url, &ollama_url).await;

    app.post("/api/triage/config")
        .json(json!({
            "aiEnabled": false,
            "laneRouting": { "enabled": true }
        }))
        .await
        .assert_ok();

    let poll = app
        .post("/api/triage/worker")
        .json(json!({ "action": "poll_now", "range": "1h" }))
        .await;
    poll.assert_ok();
    let snap = poll.json()["snapshot"].clone();
    let groups = snap["groups"].as_array().expect("queue groups");
    assert_eq!(groups.len(), 2);
    let gid1 = groups[0]["group_id"].as_str().unwrap().to_owned();
    let gid2 = groups[1]["group_id"].as_str().unwrap().to_owned();
    assert_eq!(snap["counts"]["NEEDS_REVIEW"], 2);

    // Validation checks
    app.post("/api/triage/verdict")
        .json(json!({ "groupIds": [gid1], "verdict": "INVALID" }))
        .await
        .assert_bad_request();
    app.post("/api/triage/verdict")
        .json(json!({ "groupIds": [], "verdict": "TRUE_POSITIVE" }))
        .await
        .assert_bad_request();
    app.post("/api/triage/verdict")
        .json(json!({ "groupIds": ["non-existent-group"], "verdict": "TRUE_POSITIVE" }))
        .await
        .assert_not_found();

    // Single group: NEEDS_REVIEW -> TRUE_POSITIVE
    let single_res = app
        .post("/api/triage/verdict")
        .json(json!({ "groupId": gid1, "verdict": "TRUE_POSITIVE" }))
        .await;
    single_res.assert_ok();
    let sj = single_res.json();
    assert_eq!(sj["updatedGroups"], 1);
    assert_eq!(sj["verdict"], "TRUE_POSITIVE");
    assert_eq!(sj["snapshot"]["counts"]["TRUE_POSITIVE"], 1);
    assert_eq!(sj["snapshot"]["counts"]["NEEDS_REVIEW"], 1);
    let updated_g1 = sj["snapshot"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["group_id"] == gid1)
        .expect("gid1");
    assert_eq!(updated_g1["verdict"], "TRUE_POSITIVE");
    assert_eq!(updated_g1["unanalyzed"], false);

    // Bulk multi-tenant switch: both -> FALSE_POSITIVE, then -> NEEDS_REVIEW
    let bulk_fp = app
        .post("/api/triage/verdict")
        .json(json!({ "groupIds": [gid1, gid2], "verdict": "FALSE_POSITIVE" }))
        .await;
    bulk_fp.assert_ok();
    let fpj = bulk_fp.json();
    assert_eq!(fpj["updatedGroups"], 2);
    assert_eq!(fpj["snapshot"]["counts"]["FALSE_POSITIVE"], 2);
    assert_eq!(fpj["snapshot"]["counts"]["TRUE_POSITIVE"], 0);
    assert_eq!(fpj["snapshot"]["counts"]["NEEDS_REVIEW"], 0);

    let bulk_rev = app
        .post("/api/triage/verdict")
        .json(json!({ "groupIds": [gid1, gid2], "verdict": "NEEDS_REVIEW" }))
        .await;
    bulk_rev.assert_ok();
    assert_eq!(bulk_rev.json()["snapshot"]["counts"]["NEEDS_REVIEW"], 2);

    // Batch 24h verdict switching
    app.post("/api/triage/batch24h/run")
        .json(json!({ "range": "24h" }))
        .await
        .assert_accepted();

    let mut b24_snap = Value::Null;
    for _ in 0..40 {
        let s = app.get("/api/triage/batch24h").await.json();
        if s["job"]["running"] == false && !s["groups"].as_array().is_some_and(Vec::is_empty) {
            b24_snap = s;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let b24_ids: Vec<String> = b24_snap["groups"]
        .as_array()
        .expect("b24 groups")
        .iter()
        .filter_map(|g| g["group_id"].as_str().map(ToOwned::to_owned))
        .collect();
    assert_eq!(b24_ids.len(), 2);

    let b24_tp = app
        .post("/api/triage/batch24h/verdict")
        .json(json!({ "groupIds": b24_ids, "verdict": "TRUE_POSITIVE" }))
        .await;
    b24_tp.assert_ok();
    assert_eq!(b24_tp.json()["updatedGroups"], 2);
    assert_eq!(b24_tp.json()["snapshot"]["counts"]["TRUE_POSITIVE"], 2);

    let persisted_b24 = app.get("/api/triage/batch24h").await.json();
    assert_eq!(persisted_b24["counts"]["TRUE_POSITIVE"], 2);
}

#[laravel::test]
async fn scenario_40_security_credential_redirection_and_url_scheme_validation() {
    let dir = TempDirGuard::new("s40-sec");
    let (_wazuh_url_a, _wazuh_state_a) = start_mock_wazuh().await;
    let (ollama_url, _ollama_state) = start_mock_ollama().await;

    // Second HTTP server acting as a rogue/redirected target that logs Authorization headers
    let captured_auth: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured_auth);
    let capture_router = Router::new().fallback(move |headers: HeaderMap| {
        let cap = Arc::clone(&captured_ref);
        async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            cap.lock().await.push(auth);
            (StatusCode::OK, AxumJson(json!({ "ok": true, "version": "2.4" })))
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let capture_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, capture_router).await;
    });
    let rogue_url = format!("http://{capture_addr}");

    let app = create_with_data_dir(&dir.path, &[]);
    app.post("/api/triage/config")
        .json(json!({
            "wazuh": {
                "url": _wazuh_url_a,
                "username": "wazuh_ro",
                "password": "super-secret-wazuh-pw"
            },
            "ollama": { "baseUrl": ollama_url, "model": "qwen2.5:14b" },
            "preScoring": {
                "mispEnabled": true,
                "mispUrl": _wazuh_url_a,
                "mispApiKey": "super-secret-misp-key"
            }
        }))
        .await
        .assert_ok();

    // 1. Overriding test-wazuh to another origin without a new password must NOT leak stored Wazuh password
    let _ = app
        .post("/api/triage/test-wazuh")
        .json(json!({ "url": rogue_url }))
        .await;
    {
        let auths = captured_auth.lock().await;
        for h in auths.iter().flatten() {
            assert!(
                !h.contains("c3VwZXItc2VjcmV0") && !h.contains("super-secret-wazuh-pw"),
                "Stored Wazuh password leaked to another origin: {h}"
            );
        }
    }

    // 2. Overriding test-misp to another origin without a new key must fail without sending stored MISP key
    captured_auth.lock().await.clear();
    app.post("/api/triage/test-misp")
        .json(json!({ "mispUrl": rogue_url }))
        .await
        .assert_bad_request();
    assert!(
        captured_auth.lock().await.is_empty(),
        "MISP client must not connect using stored key for a different origin"
    );

    // 3. Reject javascript:/file: schemes in Diptera and Wazuh config updates
    app.post("/api/triage/config")
        .json(json!({ "diptera": { "url": "javascript:alert(1)" } }))
        .await
        .assert_bad_request();
    app.post("/api/triage/config")
        .json(json!({ "wazuh": { "url": "file:///etc/passwd" } }))
        .await
        .assert_bad_request();

    // 4. Changing saved Wazuh/MISP URL without supplying new secret clears old stored secret
    let changed = app
        .post("/api/triage/config")
        .json(json!({
            "wazuh": { "url": rogue_url },
            "preScoring": { "mispUrl": rogue_url }
        }))
        .await;
    changed.assert_ok();
    let cfg = &changed.json()["config"];
    assert_eq!(cfg["wazuh"]["hasPassword"], false);
    assert_eq!(cfg["preScoring"]["mispHasApiKey"], false);
}
