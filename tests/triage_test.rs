use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use app::services::exclusions::evaluate_exclusions;
use app::services::triage::models::{ExclusionRule, MAX_ALERTS_PER_CASE, format_ms_iso, now_ms, parse_iso_ms};
use app::testing::create_with_data_dir;
use laravel::axum::{
    Json as AxumJson, Router,
    extract::State,
    http::StatusCode,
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
}

#[derive(Clone)]
struct MockOllamaState {
    behavior: Arc<Mutex<OllamaBehavior>>,
    requests: Arc<Mutex<Vec<Value>>>,
    tags_status: Arc<AtomicUsize>,
    models: Arc<Mutex<Vec<String>>>,
}

impl MockOllamaState {
    fn new() -> Self {
        Self {
            behavior: Arc::new(Mutex::new(OllamaBehavior::Normal)),
            requests: Arc::new(Mutex::new(Vec::new())),
            tags_status: Arc::new(AtomicUsize::new(200)),
            models: Arc::new(Mutex::new(vec![
                "hf.co/Triago/NVIDIA-Nemotron-Nano-12B-v2-Q8_0-GGUF:Q8_0".to_owned(),
                "qwen2.5:7b".to_owned(),
            ])),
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
        if asc { ta.cmp(&tb) } else { tb.cmp(&ta) }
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
                    let matched = filter_wazuh_hits(&hits, &body.0);
                    let total = matched.len();
                    let size = body.0.get("size").and_then(Value::as_u64).unwrap_or(500) as usize;
                    let sliced: Vec<Value> = matched.into_iter().take(size).collect();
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
                        let content = json!({
                            "reasoning": "Saran AI berbasis pola noise path dan user-agent berulang.",
                            "rules": [
                                {
                                    "target": "path",
                                    "mode": "wildcard",
                                    "pattern": "/apps/*/heartbeat",
                                    "ruleIds": ["31101"],
                                    "httpStatuses": ["404"],
                                    "srcIps": [],
                                    "userAgent": "",
                                    "referer": "",
                                    "note": "AI Suggested heartbeat rule"
                                }
                            ]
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
