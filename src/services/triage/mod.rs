pub mod batch24h;
pub mod grouping;
pub mod history;
pub mod lanes;
pub mod models;
pub mod persistence;
pub mod polling;
pub mod scoring;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock, broadcast, watch};
use tokio::task::JoinHandle;

use crate::config::ProvidenceConfig;
use crate::services::exclusions::{
    derive_exclusion_rule_from_alerts, derive_exclusion_rules_from_alerts, evaluate_exclusions,
    exclusion_dedup_key, extract_alert_timestamp, extract_http_status, extract_path_candidates,
    extract_src_ip, json_scalar_string, json_str, normalize_tenant_scope,
    sanitize_exclusion_rule_struct, sanitize_exclusion_rule_value,
};
use crate::services::ip_intel_client::{IpIntelClient, TestIpIntelResult};
use crate::services::misp_client::{MispClient, TestMispResult};
use crate::services::ollama_client::{
    AiSuggestExclusionsResult, OllamaClient, TestOllamaResult, severity_label,
};
use crate::services::triage::batch24h::resolve_alerts_for_exclusion;
use crate::services::triage::grouping::{
    PreGroupOptions, append_semantic_groups_to_list, dismiss_groups_in_list,
    filter_and_sort_groups, ignore_and_exclude_in_list, merge_groups_in_list,
    merge_ip_intel_lists, pre_group_by_tenant, remove_alerts_from_group_in_list, resolve_tenant,
    split_group_alerts_in_list, summarize_counts, summarize_unanalyzed_reasons,
};
use crate::services::triage::history::{
    HandoffBuildInput, PromoteRequest, build_handoff_and_history, collect_alerts_for_promote,
    prune_handoffs,
};
use crate::services::triage::lanes::{LaneRouteOptions, route_and_aggregate_lanes};
use crate::services::triage::models::{
    AiEvalConfusion, AiEvalModelRow, AiEvalPendingGroup, AiEvalQuery, AiEvalSummary,
    AiEvaluationEntry, AiEvaluationsResponse, AppError, Batch24hJob, Batch24hSnapshot,
    Batch24hState, CaseHistoryEntry, ClientServerConfig, DEFAULT_SYSTEM_PROMPT, DipteraConfig,
    DivertedGroupDetailResponse, DivertedGroupEntry, EmbeddingDedupDetailResponse,
    EmbeddingDedupEntry, ExcludedRuleHit, ExclusionRule, GroupDetailResponse, HandoffPayload,
    HistoryQuery, IpIntelConfig, IpIntelSummary, LEGACY_DEFAULT_SYSTEM_PROMPT, LaneDailyStat,
    LaneRoutingConfig, LiveFeedItem, LiveFeedQuery, LiveFeedResponse, MAX_ACTIVE_GROUPS,
    MAX_AI_EVALUATIONS, MAX_CASE_HISTORY, MAX_DEDUP_ENTRIES, MAX_DEDUP_SAMPLE_ALERTS,
    MAX_DIVERTED_ENTRIES, MAX_DIVERTED_SAMPLE_ALERTS, MAX_LANE_DAILY_DAYS,
    MAX_PRE_DROPPED_ENTRIES, MAX_PRE_DROPPED_SAMPLE_ALERTS, MAX_SEEN_IDS, OllamaConfig, PollWindow,
    PreDroppedDetailResponse, PreDroppedEntry, PreScoringConfig, QueueFilters, QueueSnapshot,
    ServerConfig, StatsSummary, StatsVerdicts, StoredHandoff, TenantStatRow, TriageGroup,
    TriageOverviewResponse, TriageState, TriageStatsResponse, VALID_VERDICTS, VerdictStatBucket,
    WazuhConfig, WorkerStatusSnapshot, default_exclusion_rules, default_ollama_model,
    format_ms_iso, now_iso, now_ms, parse_iso_ms, random_hex,
};
use crate::services::triage::persistence::{
    SecretCipher, read_json_safe, trim_seen_ids, write_json_atomic, write_json_atomic_secure,
};
use crate::services::triage::polling::{
    CancelSignal, TenantAiRunInput, collect_seen_ids, extract_newest_timestamp, poll_range_ms,
    resolve_poll_window, run_ai_on_tenant_buckets, severity_bounds,
};
use crate::services::triage::scoring::{current_utc_day_key, record_daily_counts};
use crate::services::wazuh_client::{
    FetchByIdsResult, QueryWazuhParams, TestWazuhResult, discover_wazuh_tenants,
    fetch_wazuh_by_ids, fetch_wazuh_samples_by_rule_id, query_wazuh_alerts, request_json,
    test_wazuh_connection,
};

#[derive(Debug, Clone)]
pub struct SseMessage {
    pub event: &'static str,
    pub data: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollOnceInput {
    #[serde(default)]
    pub range: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub size: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatchUpInput {
    #[serde(default)]
    pub since_iso: Option<String>,
    #[serde(default)]
    pub enable_worker: Option<bool>,
    #[serde(default)]
    pub page_size: Option<usize>,
    #[serde(default)]
    pub max_pages: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReanalyzeInput {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub enable_ai: Option<bool>,
    #[serde(default)]
    pub group_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Batch24hRunInput {
    #[serde(default)]
    pub range: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub size: Option<usize>,
    #[serde(default)]
    pub tenant_filter: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IgnoreAndExcludeInput {
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub alert_ids: Vec<String>,
    #[serde(default)]
    pub rules: Vec<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuggestExclusionInput {
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub alert_ids: Vec<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveEvaluationInput {
    #[serde(default)]
    pub group_id: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub analyst_verdict: String,
    #[serde(default)]
    pub score: Option<u8>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub apply_verdict: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryListResponse {
    pub ok: bool,
    pub total: usize,
    pub items: Vec<CaseHistoryEntry>,
}

pub struct TriageEngine {
    data_dir: PathBuf,
    secret_cipher: Option<SecretCipher>,
    config: RwLock<ServerConfig>,
    state: RwLock<TriageState>,
    batch24h: RwLock<Batch24hState>,
    case_history: RwLock<Vec<CaseHistoryEntry>>,
    evaluations: RwLock<Vec<AiEvaluationEntry>>,
    handoffs: RwLock<HashMap<String, StoredHandoff>>,
    ollama: OllamaClient,
    ip_intel: IpIntelClient,
    misp: MispClient,
    poll_lock: Mutex<()>,
    batch24h_lock: Mutex<()>,
    poll_epoch_tx: watch::Sender<u64>,
    batch24h_epoch_tx: watch::Sender<u64>,
    scheduler_handle: Mutex<Option<JoinHandle<()>>>,
    sse_tx: broadcast::Sender<SseMessage>,
}

impl TriageEngine {
    pub fn new(prov_cfg: &ProvidenceConfig) -> Arc<Self> {
        let data_dir = PathBuf::from(&prov_cfg.data_dir);
        let _ = std::fs::create_dir_all(&data_dir);
        let secret_cipher = SecretCipher::load_or_init(&data_dir)
            .map_err(|err| {
                tracing::error!(error = %err, "Failed to initialize config encryption key");
                err
            })
            .ok();

        let config_path = data_dir.join("triage_config.json");
        let state_path = data_dir.join("triage_state.json");
        let batch_path = data_dir.join("batch24h_state.json");
        let history_path = data_dir.join("case_history.json");
        let evaluations_path = data_dir.join("ai_evaluations.json");

        let mut cfg: ServerConfig = read_json_safe(&config_path).unwrap_or_else(|| ServerConfig {
            worker_enabled: false,
            ai_enabled: true,
            diptera: DipteraConfig {
                url: prov_cfg.diptera_url.clone(),
                default_workspace: prov_cfg.default_workspace.clone(),
            },
            known_tenants: prov_cfg.known_tenants.clone(),
            wazuh: WazuhConfig::default(),
            ollama: OllamaConfig::default(),
            ip_intel: IpIntelConfig {
                enabled: prov_cfg.ip_intel_enabled,
                mode: prov_cfg.ip_intel_mode.clone(),
                sidecar_url: prov_cfg.ip_intel_sidecar_url.clone(),
                pg_host: prov_cfg.ip_intel_pg_host.clone(),
                pg_port: prov_cfg.ip_intel_pg_port,
                pg_database: prov_cfg.ip_intel_pg_database.clone(),
                pg_user: prov_cfg.ip_intel_pg_user.clone(),
                pg_password: prov_cfg.ip_intel_pg_password.clone(),
                pg_ssl_mode: prov_cfg.ip_intel_pg_ssl_mode.clone(),
                ..IpIntelConfig::default()
            },
            pre_scoring: PreScoringConfig::default(),
            lane_routing: LaneRoutingConfig::default(),
            exclusion_rules: default_exclusion_rules(),
            updated_at: None,
        });

        if let Some(ref cipher) = secret_cipher {
            cfg.wazuh.password = cipher.decrypt_secret(&cfg.wazuh.password);
            cfg.ip_intel.pg_password = cipher.decrypt_secret(&cfg.ip_intel.pg_password);
            cfg.pre_scoring.misp_api_key = cipher.decrypt_secret(&cfg.pre_scoring.misp_api_key);
        }
        let prompt_trimmed = cfg.ollama.system_prompt.trim();
        if prompt_trimmed.is_empty() || prompt_trimmed == LEGACY_DEFAULT_SYSTEM_PROMPT.trim() {
            cfg.ollama.system_prompt = DEFAULT_SYSTEM_PROMPT.to_owned();
        }
        if cfg.diptera.default_workspace.trim().is_empty() {
            cfg.diptera.default_workspace = prov_cfg.default_workspace.clone();
        }
        if cfg.ollama.model.trim().is_empty() {
            cfg.ollama.model = default_ollama_model();
        }
        if cfg.wazuh.poll_interval_min == 0 {
            cfg.wazuh.poll_interval_min = 3;
        }
        if cfg.wazuh.live_refresh_sec == 0 {
            cfg.wazuh.live_refresh_sec = 10;
        }
        cfg.exclusion_rules = cfg
            .exclusion_rules
            .iter()
            .enumerate()
            .filter_map(|(i, r)| sanitize_exclusion_rule_struct(r.clone(), i))
            .collect();

        let mut state: TriageState = read_json_safe(&state_path).unwrap_or_default();
        state.worker_status.running = false;
        state.worker_status.phase = "idle".into();
        state.worker_status.ai_active = cfg.ai_enabled;
        state.worker_status.ai_model = cfg.ollama.model.clone();

        let mut batch24h: Batch24hState = read_json_safe(&batch_path).unwrap_or_default();
        if batch24h.job.running {
            batch24h.job.running = false;
            batch24h.job.phase = "idle".into();
            batch24h.job.message = "Siap menarik alert 24 jam terakhir".into();
        }

        let case_history: Vec<CaseHistoryEntry> =
            read_json_safe(&history_path).unwrap_or_default();
        let evaluations: Vec<AiEvaluationEntry> =
            read_json_safe(&evaluations_path).unwrap_or_default();

        let (sse_tx, _) = broadcast::channel(128);
        let (poll_epoch_tx, _) = watch::channel(1u64);
        let (batch24h_epoch_tx, _) = watch::channel(1u64);

        Arc::new(Self {
            data_dir,
            secret_cipher,
            config: RwLock::new(cfg),
            state: RwLock::new(state),
            batch24h: RwLock::new(batch24h),
            case_history: RwLock::new(case_history),
            evaluations: RwLock::new(evaluations),
            handoffs: RwLock::new(HashMap::new()),
            ollama: OllamaClient::new(),
            ip_intel: IpIntelClient::new(),
            misp: MispClient::new(),
            poll_lock: Mutex::new(()),
            batch24h_lock: Mutex::new(()),
            poll_epoch_tx,
            batch24h_epoch_tx,
            scheduler_handle: Mutex::new(None),
            sse_tx,
        })
    }

    fn poll_epoch(&self) -> u64 {
        *self.poll_epoch_tx.borrow()
    }

    fn bump_poll_epoch(&self) -> u64 {
        let mut next = 0u64;
        self.poll_epoch_tx.send_modify(|v| {
            *v += 1;
            next = *v;
        });
        next
    }

    fn poll_cancel_signal(&self, expected: u64) -> CancelSignal {
        CancelSignal::new(self.poll_epoch_tx.subscribe(), expected)
    }

    fn batch24h_epoch(&self) -> u64 {
        *self.batch24h_epoch_tx.borrow()
    }

    fn bump_batch24h_epoch(&self) -> u64 {
        let mut next = 0u64;
        self.batch24h_epoch_tx.send_modify(|v| {
            *v += 1;
            next = *v;
        });
        next
    }

    fn batch24h_cancel_signal(&self, expected: u64) -> CancelSignal {
        CancelSignal::new(self.batch24h_epoch_tx.subscribe(), expected)
    }

    pub fn subscribe_sse(&self) -> broadcast::Receiver<SseMessage> {
        self.sse_tx.subscribe()
    }

    async fn emit_state_event(&self) {
        if self.sse_tx.receiver_count() == 0 {
            return;
        }
        let snap = self.get_queue_snapshot_compact(QueueFilters::default()).await;
        if let Ok(json_str) = serde_json::to_string(&snap) {
            let _ = self.sse_tx.send(SseMessage {
                event: "state",
                data: json_str,
            });
        }
    }

    async fn emit_worker_event(&self) {
        if self.sse_tx.receiver_count() == 0 {
            return;
        }
        let ws = self.get_worker_status().await;
        if let Ok(json_str) = serde_json::to_string(&ws) {
            let _ = self.sse_tx.send(SseMessage {
                event: "worker",
                data: json_str,
            });
        }
    }

    async fn emit_batch24h_event(&self) {
        if self.sse_tx.receiver_count() == 0 {
            return;
        }
        let snap = self
            .get_batch24h_snapshot_compact(QueueFilters::default())
            .await;
        if let Ok(json_str) = serde_json::to_string(&snap) {
            let _ = self.sse_tx.send(SseMessage {
                event: "batch24h",
                data: json_str,
            });
        }
    }

    async fn save_config(&self, cfg: &ServerConfig) -> Result<(), AppError> {
        let path = self.data_dir.join("triage_config.json");
        let mut to_disk = cfg.clone();
        if let Some(ref cipher) = self.secret_cipher {
            to_disk.wazuh.password = cipher
                .encrypt_secret(&to_disk.wazuh.password)
                .map_err(|err| AppError::with_status(500, err))?;
            to_disk.ip_intel.pg_password = cipher
                .encrypt_secret(&to_disk.ip_intel.pg_password)
                .map_err(|err| AppError::with_status(500, err))?;
            to_disk.pre_scoring.misp_api_key = cipher
                .encrypt_secret(&to_disk.pre_scoring.misp_api_key)
                .map_err(|err| AppError::with_status(500, err))?;
        }
        write_json_atomic_secure(&path, &to_disk).map_err(|err| {
            tracing::error!(path = %path.display(), error = %err, "Failed to persist triage_config.json");
            AppError::with_status(500, format!("Gagal menyimpan konfigurasi ke disk: {err}"))
        })
    }

    async fn save_state(&self, st: &TriageState) {
        let path = self.data_dir.join("triage_state.json");
        if let Err(err) = write_json_atomic(&path, st) {
            tracing::warn!(path = %path.display(), error = %err, "Failed to persist triage_state.json");
        }
    }

    async fn save_batch24h(&self, b: &Batch24hState) {
        let path = self.data_dir.join("batch24h_state.json");
        if let Err(err) = write_json_atomic(&path, b) {
            tracing::warn!(path = %path.display(), error = %err, "Failed to persist batch24h_state.json");
        }
    }

    async fn save_history(&self, hist: &[CaseHistoryEntry]) {
        let path = self.data_dir.join("case_history.json");
        if let Err(err) = write_json_atomic(&path, &hist) {
            tracing::warn!(path = %path.display(), error = %err, "Failed to persist case_history.json");
        }
    }

    async fn save_evaluations(&self, list: &[AiEvaluationEntry]) {
        let path = self.data_dir.join("ai_evaluations.json");
        if let Err(err) = write_json_atomic(&path, &list) {
            tracing::warn!(path = %path.display(), error = %err, "Failed to persist ai_evaluations.json");
        }
    }

    pub async fn apply_scheduler(self: &Arc<Self>) {
        let (worker_enabled, interval_min) = {
            let cfg = self.config.read().await;
            (cfg.worker_enabled, cfg.wazuh.poll_interval_min.clamp(1, 1440))
        };

        let mut handle_guard = self.scheduler_handle.lock().await;
        if let Some(old) = handle_guard.take() {
            old.abort();
        }

        if !worker_enabled {
            self.state.write().await.worker_status.next_poll_at = None;
            return;
        }

        let next_at = format_ms_iso(now_ms() + (interval_min as i64 * 60_000));
        self.state.write().await.worker_status.next_poll_at = Some(next_at);

        let engine = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let interval_dur = Duration::from_secs(interval_min * 60);
            loop {
                tokio::time::sleep(interval_dur).await;
                if !engine.config.read().await.worker_enabled {
                    break;
                }
                let _ = engine.poll_once(PollOnceInput::default()).await;
                let cur_min = engine
                    .config
                    .read()
                    .await
                    .wazuh
                    .poll_interval_min
                    .clamp(1, 1440);
                let next = format_ms_iso(now_ms() + (cur_min as i64 * 60_000));
                engine.state.write().await.worker_status.next_poll_at = Some(next);
            }
        });
        *handle_guard = Some(handle);
    }

    pub async fn stop_scheduler(&self) {
        let mut handle_guard = self.scheduler_handle.lock().await;
        if let Some(old) = handle_guard.take() {
            old.abort();
        }
    }

    pub async fn get_client_config(&self) -> ClientServerConfig {
        let cfg = self.config.read().await;
        ClientServerConfig::from(&*cfg)
    }

    pub async fn update_config(
        self: &Arc<Self>,
        patch: Value,
    ) -> Result<ClientServerConfig, AppError> {
        let Some(obj) = patch.as_object() else {
            return Err(AppError::bad_request(
                "Body konfigurasi harus berupa JSON object.",
            ));
        };

        let mut should_poll_now = false;
        let snapshot = {
            let mut cfg_guard = self.config.write().await;
            let mut next_cfg = cfg_guard.clone();

            if let Some(v) = obj.get("workerEnabled").and_then(Value::as_bool) {
                if v && !next_cfg.worker_enabled {
                    should_poll_now = true;
                }
                next_cfg.worker_enabled = v;
            }
            if let Some(v) = obj.get("aiEnabled").and_then(Value::as_bool) {
                next_cfg.ai_enabled = v;
            }
            if let Some(dip) = obj.get("diptera").and_then(Value::as_object) {
                if let Some(u) = dip.get("url").and_then(Value::as_str) {
                    next_cfg.diptera.url = validate_http_url_optional(u, "Diptera URL", true)?;
                }
                if let Some(ws) = dip.get("defaultWorkspace").and_then(Value::as_str) {
                    let s = ws.trim();
                    next_cfg.diptera.default_workspace = if s.is_empty() {
                        "asoc".into()
                    } else {
                        s.to_owned()
                    };
                }
            }
            if let Some(kt) = obj.get("knownTenants").and_then(Value::as_array) {
                let mut tenants = Vec::new();
                for item in kt {
                    if let Some(s) = item.as_str() {
                        let t = s.trim().to_ascii_lowercase();
                        if !t.is_empty() && !tenants.contains(&t) {
                            tenants.push(t);
                        }
                    }
                }
                next_cfg.known_tenants = tenants;
            }
            if let Some(w) = obj.get("wazuh").and_then(Value::as_object) {
                let prev_wazuh_url = next_cfg.wazuh.url.clone();
                let mut url_changed = false;
                if let Some(u) = w.get("url").and_then(Value::as_str) {
                    let clean_url = validate_http_url_optional(u, "Wazuh URL", false)?;
                    url_changed = !clean_url.is_empty() && !same_url_origin(&prev_wazuh_url, &clean_url);
                    next_cfg.wazuh.url = clean_url;
                }
                if let Some(ip) = w.get("indexPattern").and_then(Value::as_str) {
                    let s = ip.trim();
                    if !s.is_empty() {
                        next_cfg.wazuh.index_pattern = s.to_owned();
                    }
                }
                if let Some(u) = w.get("username").and_then(Value::as_str) {
                    next_cfg.wazuh.username = u.trim().to_owned();
                }
                if w.get("clearPassword").and_then(Value::as_bool).unwrap_or(false) {
                    next_cfg.wazuh.password.clear();
                } else if let Some(p) = w.get("password").and_then(Value::as_str)
                    && !p.is_empty()
                {
                    next_cfg.wazuh.password = p.to_owned();
                } else if url_changed {
                    next_cfg.wazuh.password.clear();
                }
                if let Some(b) = w.get("allowSelfSigned").and_then(Value::as_bool) {
                    next_cfg.wazuh.allow_self_signed = b;
                }
                if let Some(sp) = w.get("severityPreset").and_then(Value::as_str) {
                    let s = sp.trim().to_ascii_lowercase();
                    if !s.is_empty() {
                        next_cfg.wazuh.severity_preset = s;
                    }
                }
                if let Some(mn) = w.get("minRuleLevel").and_then(Value::as_i64) {
                    next_cfg.wazuh.min_rule_level = mn.clamp(0, 15);
                }
                if let Some(mx) = w.get("maxRuleLevel").and_then(Value::as_i64) {
                    next_cfg.wazuh.max_rule_level = mx.clamp(0, 15);
                }
                let (lo, hi) = severity_bounds(
                    &next_cfg.wazuh.severity_preset,
                    next_cfg.wazuh.min_rule_level,
                    next_cfg.wazuh.max_rule_level,
                );
                next_cfg.wazuh.min_rule_level = lo;
                next_cfg.wazuh.max_rule_level = hi;

                if let Some(pi) = w.get("pollIntervalMin").and_then(Value::as_u64) {
                    next_cfg.wazuh.poll_interval_min = pi.clamp(1, 1440);
                }
                if let Some(lr) = w.get("liveRefreshSec").and_then(Value::as_u64) {
                    next_cfg.wazuh.live_refresh_sec = lr.clamp(5, 3600);
                }
                if let Some(dfs) = w.get("defaultFetchSize").and_then(Value::as_u64) {
                    next_cfg.wazuh.default_fetch_size = dfs as usize;
                }
                if let Some(tm) = w.get("tenantMapping").and_then(Value::as_object) {
                    let mut map = BTreeMap::new();
                    for (k, val) in tm {
                        let pat = k.trim();
                        if let Some(target) = val.as_str().map(str::trim)
                            && !pat.is_empty()
                            && !target.is_empty()
                        {
                            map.insert(pat.to_owned(), target.to_owned());
                        }
                    }
                    next_cfg.wazuh.tenant_mapping = map;
                }
            }
            if let Some(o) = obj.get("ollama").and_then(Value::as_object) {
                if let Some(u) = o.get("baseUrl").and_then(Value::as_str) {
                    let clean = validate_http_url_optional(u, "Ollama URL", false)?;
                    if !clean.is_empty() {
                        next_cfg.ollama.base_url = clean;
                    }
                }
                if let Some(m) = o.get("model").and_then(Value::as_str) {
                    let s = m.trim();
                    if !s.is_empty() {
                        next_cfg.ollama.model = s.to_owned();
                    }
                }
                if let Some(v) = o.get("temperature").and_then(Value::as_f64) {
                    next_cfg.ollama.temperature = v.clamp(0.0, 2.0);
                }
                if let Some(v) = o.get("numCtx").and_then(Value::as_u64) {
                    next_cfg.ollama.num_ctx = (v as u32).clamp(1024, 131072);
                }
                if let Some(v) = o.get("numPredict").and_then(Value::as_u64) {
                    next_cfg.ollama.num_predict = (v as u32).clamp(256, 32768);
                }
                if let Some(v) = o.get("topP").and_then(Value::as_f64) {
                    next_cfg.ollama.top_p = v.clamp(0.0, 1.0);
                }
                if let Some(v) = o.get("topK").and_then(Value::as_u64) {
                    next_cfg.ollama.top_k = (v as u32).clamp(1, 200);
                }
                if let Some(v) = o.get("repeatPenalty").and_then(Value::as_f64) {
                    next_cfg.ollama.repeat_penalty = v.clamp(0.8, 2.0);
                }
                if let Some(v) = o.get("microBatchSize").and_then(Value::as_u64) {
                    next_cfg.ollama.micro_batch_size = (v as usize).clamp(1, 30);
                }
                if let Some(v) = o.get("timeoutSec").and_then(Value::as_u64) {
                    next_cfg.ollama.timeout_sec = v.clamp(10, 600);
                }
                if let Some(v) = o.get("keepAlive").and_then(Value::as_str) {
                    let s = v.trim();
                    if !s.is_empty() {
                        next_cfg.ollama.keep_alive = s.to_owned();
                    }
                }
                if let Some(v) = o.get("think").and_then(Value::as_bool) {
                    next_cfg.ollama.think = v;
                }
                if let Some(v) = o.get("useJsonSchema").and_then(Value::as_bool) {
                    next_cfg.ollama.use_json_schema = v;
                }
                if let Some(v) = o.get("systemPrompt").and_then(Value::as_str) {
                    let s = v.trim();
                    if !s.is_empty() {
                        next_cfg.ollama.system_prompt = s.to_owned();
                    }
                }
            }
            if let Some(rules) = obj.get("exclusionRules").and_then(Value::as_array) {
                let mut seen_keys = HashSet::new();
                let mut clean = Vec::new();
                for (i, rv) in rules.iter().enumerate() {
                    if let Some(san) = sanitize_exclusion_rule_value(rv, i) {
                        let key = exclusion_dedup_key(&san);
                        if seen_keys.insert(key) {
                            clean.push(san);
                        }
                    }
                }
                next_cfg.exclusion_rules = clean;
            }

            let mut clear_ip_intel_cache = false;
            if let Some(ip_obj) = obj.get("ipIntel").and_then(Value::as_object) {
                let prev_pg_host = next_cfg.ip_intel.pg_host.clone();
                let prev_pg_port = next_cfg.ip_intel.pg_port;
                if let Some(v) = ip_obj.get("enabled").and_then(Value::as_bool) {
                    next_cfg.ip_intel.enabled = v;
                }
                if let Some(v) = ip_obj.get("mode").and_then(Value::as_str) {
                    let norm = v.trim().to_ascii_lowercase();
                    if matches!(norm.as_str(), "sidecar" | "postgres") {
                        next_cfg.ip_intel.mode = norm;
                    }
                }
                if let Some(v) = ip_obj.get("sidecarUrl").and_then(Value::as_str) {
                    next_cfg.ip_intel.sidecar_url =
                        validate_http_url_optional(v, "IP Intel Sidecar URL", false)?;
                }
                if let Some(v) = ip_obj.get("pgHost").and_then(Value::as_str) {
                    next_cfg.ip_intel.pg_host = v.trim().to_owned();
                }
                if let Some(v) = ip_obj.get("pgPort").and_then(Value::as_u64) {
                    next_cfg.ip_intel.pg_port = (v as u16).max(1);
                }
                if let Some(v) = ip_obj.get("pgDatabase").and_then(Value::as_str) {
                    next_cfg.ip_intel.pg_database = v.trim().to_owned();
                }
                if let Some(v) = ip_obj.get("pgUser").and_then(Value::as_str) {
                    next_cfg.ip_intel.pg_user = v.trim().to_owned();
                }
                let pg_changed = !same_pg_endpoint(
                    &prev_pg_host,
                    prev_pg_port,
                    &next_cfg.ip_intel.pg_host,
                    next_cfg.ip_intel.pg_port,
                );
                if let Some(v) = ip_obj.get("pgPassword").and_then(Value::as_str)
                    && !v.is_empty()
                {
                    next_cfg.ip_intel.pg_password = v.to_owned();
                } else if pg_changed {
                    next_cfg.ip_intel.pg_password.clear();
                }
                if let Some(v) = ip_obj.get("pgSslMode").and_then(Value::as_str) {
                    let norm = v.trim().to_ascii_lowercase();
                    if matches!(norm.as_str(), "disable" | "prefer" | "require") {
                        next_cfg.ip_intel.pg_ssl_mode = norm;
                    }
                }
                if let Some(v) = ip_obj.get("queryTimeoutSec").and_then(Value::as_u64) {
                    next_cfg.ip_intel.query_timeout_sec = v.clamp(1, 30);
                }
                if let Some(v) = ip_obj.get("cacheTtlSec").and_then(Value::as_u64) {
                    next_cfg.ip_intel.cache_ttl_sec = v.clamp(10, 3600);
                }
                if let Some(v) = ip_obj.get("maxPromptIps").and_then(Value::as_u64) {
                    next_cfg.ip_intel.max_prompt_ips = (v as usize).clamp(1, 15);
                }
                clear_ip_intel_cache = true;
            }
            if clear_ip_intel_cache {
                self.ip_intel.clear_cache().await;
            }

            let mut clear_misp_cache = false;
            if let Some(ps_obj) = obj.get("preScoring").and_then(Value::as_object) {
                let parse_str_vec = |val: &Value| -> Vec<String> {
                    val.as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::trim))
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned)
                                .collect()
                        })
                        .unwrap_or_default()
                };
                if let Some(v) = ps_obj.get("enabled").and_then(Value::as_bool) {
                    next_cfg.pre_scoring.enabled = v;
                }
                if let Some(v) = ps_obj.get("rulesVersion").and_then(Value::as_str)
                    && !v.trim().is_empty()
                {
                    next_cfg.pre_scoring.rules_version = v.trim().to_owned();
                }
                if let Some(v) = ps_obj.get("directSelectThreshold").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.direct_select_threshold = (v as i32).clamp(1, 50);
                }
                if let Some(v) = ps_obj.get("greyZoneMin").and_then(Value::as_i64) {
                    let max_g = next_cfg.pre_scoring.direct_select_threshold;
                    next_cfg.pre_scoring.grey_zone_min = (v as i32).clamp(0, max_g);
                }
                if let Some(v) = ps_obj.get("weightHighSeverity").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.weight_high_severity = (v as i32).clamp(-20, 20);
                }
                if let Some(v) = ps_obj.get("weightIocMatch").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.weight_ioc_match = (v as i32).clamp(-20, 20);
                }
                if let Some(v) = ps_obj.get("weightIpSuspicious").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.weight_ip_suspicious = (v as i32).clamp(-20, 20);
                }
                if let Some(v) = ps_obj.get("ipIntelHighThreshold").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.ip_intel_high_threshold = v.clamp(1, 100);
                    if next_cfg.pre_scoring.ip_intel_suspicious_threshold
                        > next_cfg.pre_scoring.ip_intel_high_threshold
                    {
                        next_cfg.pre_scoring.ip_intel_suspicious_threshold =
                            next_cfg.pre_scoring.ip_intel_high_threshold;
                    }
                }
                if let Some(v) = ps_obj
                    .get("ipIntelSuspiciousThreshold")
                    .and_then(Value::as_i64)
                {
                    let max_s = next_cfg.pre_scoring.ip_intel_high_threshold.clamp(1, 100);
                    next_cfg.pre_scoring.ip_intel_suspicious_threshold = v.clamp(1, max_s);
                }
                if let Some(v) = ps_obj.get("weightMitrePriority").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.weight_mitre_priority = (v as i32).clamp(-20, 20);
                }
                if let Some(v) = ps_obj.get("weightCriticalAgent").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.weight_critical_agent = (v as i32).clamp(-20, 20);
                }
                if let Some(v) = ps_obj.get("weightFrequencySpike").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.weight_frequency_spike = (v as i32).clamp(-20, 20);
                }
                if let Some(v) = ps_obj.get("weightKnownNoise").and_then(Value::as_i64) {
                    next_cfg.pre_scoring.weight_known_noise = (v as i32).clamp(-20, 20);
                }
                if let Some(v) = ps_obj.get("spikeMultiplier").and_then(Value::as_f64) {
                    next_cfg.pre_scoring.spike_multiplier = v.clamp(1.1, 50.0);
                }
                if let Some(v) = ps_obj.get("priorityMitreTechniques") {
                    next_cfg.pre_scoring.priority_mitre_techniques = parse_str_vec(v)
                        .into_iter()
                        .map(|s| s.to_ascii_uppercase())
                        .collect();
                }
                if let Some(v) = ps_obj.get("criticalAgents") {
                    next_cfg.pre_scoring.critical_agents = parse_str_vec(v);
                }
                if let Some(v) = ps_obj.get("knownNoiseRuleIds") {
                    next_cfg.pre_scoring.known_noise_rule_ids = parse_str_vec(v);
                }
                if let Some(v) = ps_obj.get("mispEnabled").and_then(Value::as_bool) {
                    next_cfg.pre_scoring.misp_enabled = v;
                }
                let prev_misp_url = next_cfg.pre_scoring.misp_url.clone();
                let mut misp_url_changed = false;
                if let Some(v) = ps_obj.get("mispUrl").and_then(Value::as_str) {
                    let clean_misp = validate_http_url_optional(v, "MISP URL", false)?;
                    misp_url_changed =
                        !clean_misp.is_empty() && !same_url_origin(&prev_misp_url, &clean_misp);
                    next_cfg.pre_scoring.misp_url = clean_misp;
                }
                if ps_obj
                    .get("clearMispApiKey")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    next_cfg.pre_scoring.misp_api_key.clear();
                } else if let Some(v) = ps_obj.get("mispApiKey").and_then(Value::as_str)
                    && !v.trim().is_empty()
                {
                    next_cfg.pre_scoring.misp_api_key = v.trim().to_owned();
                } else if misp_url_changed {
                    next_cfg.pre_scoring.misp_api_key.clear();
                }
                if let Some(v) = ps_obj.get("mispAllowSelfSigned").and_then(Value::as_bool) {
                    next_cfg.pre_scoring.misp_allow_self_signed = v;
                }
                if let Some(v) = ps_obj.get("mispCacheTtlSec").and_then(Value::as_u64) {
                    next_cfg.pre_scoring.misp_cache_ttl_sec = v.clamp(30, 86400);
                }
                if let Some(v) = ps_obj.get("embeddingDedupEnabled").and_then(Value::as_bool) {
                    next_cfg.pre_scoring.embedding_dedup_enabled = v;
                }
                if let Some(v) = ps_obj.get("embeddingModel").and_then(Value::as_str)
                    && !v.trim().is_empty()
                {
                    next_cfg.pre_scoring.embedding_model = v.trim().to_owned();
                }
                if let Some(v) = ps_obj
                    .get("embeddingSimilarityThreshold")
                    .and_then(Value::as_f64)
                {
                    next_cfg.pre_scoring.embedding_similarity_threshold = v.clamp(0.5, 0.999);
                }
                clear_misp_cache = true;
            }
            if clear_misp_cache {
                self.misp.clear_cache().await;
            }

            if let Some(lr_obj) = obj.get("laneRouting").and_then(Value::as_object) {
                let parse_rule_vec = |val: &Value| -> Vec<String> {
                    match val {
                        Value::Array(arr) => arr
                            .iter()
                            .filter_map(|v| match v {
                                Value::String(s) => Some(s.trim().to_owned()),
                                Value::Number(n) => Some(n.to_string()),
                                _ => None,
                            })
                            .filter(|s| !s.is_empty())
                            .collect(),
                        Value::String(s) => s
                            .split(|c: char| c == ',' || c == '\n' || c.is_whitespace())
                            .map(str::trim)
                            .filter(|x| !x.is_empty())
                            .map(ToOwned::to_owned)
                            .collect(),
                        _ => Vec::new(),
                    }
                };
                if let Some(v) = lr_obj.get("enabled").and_then(Value::as_bool) {
                    next_cfg.lane_routing.enabled = v;
                }
                if let Some(v) = lr_obj.get("divertVulnRuleIds") {
                    next_cfg.lane_routing.divert_vuln_rule_ids = parse_rule_vec(v);
                }
                if let Some(v) = lr_obj.get("divertAgentHealthRuleIds") {
                    next_cfg.lane_routing.divert_agent_health_rule_ids = parse_rule_vec(v);
                }
                if let Some(v) = lr_obj.get("lane2WebVolumeRuleIds") {
                    next_cfg.lane_routing.lane2_web_volume_rule_ids = parse_rule_vec(v);
                }
                if let Some(v) = lr_obj.get("lane3HostContextRuleIds") {
                    next_cfg.lane_routing.lane3_host_context_rule_ids = parse_rule_vec(v);
                }
                if let Some(v) = lr_obj.get("dpkgRuleIds") {
                    next_cfg.lane_routing.dpkg_rule_ids = parse_rule_vec(v);
                }
                if let Some(v) = lr_obj.get("lane4AttackRuleIds") {
                    next_cfg.lane_routing.lane4_attack_rule_ids = parse_rule_vec(v);
                }
                let mut touched_policy_lists = false;
                if let Some(v) = lr_obj.get("officialNoiseRuleIds") {
                    next_cfg.lane_routing.official_noise_rule_ids = parse_rule_vec(v);
                    touched_policy_lists = true;
                }
                if let Some(v) = lr_obj.get("alwaysReportRuleIds") {
                    next_cfg.lane_routing.always_report_rule_ids = parse_rule_vec(v);
                    touched_policy_lists = true;
                }
                let prev_approver = next_cfg.lane_routing.approved_by.clone();
                if let Some(v) = lr_obj.get("approvedBy").and_then(Value::as_str) {
                    next_cfg.lane_routing.approved_by = v.trim().to_owned();
                }
                if !next_cfg.lane_routing.approved_by.is_empty()
                    && (next_cfg.lane_routing.approved_by != prev_approver
                        || touched_policy_lists
                        || next_cfg.lane_routing.approved_at.is_none())
                {
                    next_cfg.lane_routing.approved_at = Some(now_iso());
                } else if next_cfg.lane_routing.approved_by.is_empty() {
                    next_cfg.lane_routing.approved_at = None;
                }
                if let Some(v) = lr_obj.get("neuropetraAutoPass").and_then(Value::as_bool) {
                    next_cfg.lane_routing.neuropetra_auto_pass = v;
                }
                if let Some(v) = lr_obj.get("tzOffsetMinutes").and_then(Value::as_i64) {
                    next_cfg.lane_routing.tz_offset_minutes = (v as i32).clamp(-720, 840);
                }
            }

            next_cfg.updated_at = Some(now_iso());
            self.save_config(&next_cfg).await?;
            *cfg_guard = next_cfg;

            let mut st = self.state.write().await;
            if cfg_guard.worker_enabled {
                st.worker_paused_at = None;
            } else if st.worker_paused_at.is_none() {
                st.worker_paused_at = Some(now_iso());
            }
            st.worker_status.ai_active = cfg_guard.ai_enabled;
            st.worker_status.ai_model = cfg_guard.ollama.model.clone();
            self.save_state(&st).await;

            ClientServerConfig::from(&*cfg_guard)
        };

        self.apply_scheduler().await;
        if should_poll_now && !snapshot.wazuh.url.is_empty() {
            let engine = Arc::clone(self);
            tokio::spawn(async move {
                let _ = engine.poll_once(PollOnceInput::default()).await;
            });
        }
        self.emit_worker_event().await;
        self.emit_state_event().await;
        Ok(snapshot)
    }

    pub async fn test_wazuh(&self, override_cfg: Option<Value>) -> Result<TestWazuhResult, AppError> {
        let mut w = self.config.read().await.wazuh.clone();
        let saved_url = w.url.clone();
        if let Some(ov) = override_cfg.and_then(|v| v.as_object().cloned()) {
            let inner = ov.get("wazuh").and_then(Value::as_object).unwrap_or(&ov);
            let mut url_changed = false;
            if let Some(u) = inner.get("url").and_then(Value::as_str) {
                let clean = validate_http_url_optional(u, "Wazuh URL", false)?;
                url_changed = !clean.is_empty() && !same_url_origin(&saved_url, &clean);
                w.url = clean;
            }
            if let Some(ip) = inner.get("indexPattern").and_then(Value::as_str)
                && !ip.trim().is_empty()
            {
                w.index_pattern = ip.trim().to_owned();
            }
            if let Some(u) = inner.get("username").and_then(Value::as_str) {
                w.username = u.trim().to_owned();
            }
            if let Some(p) = inner.get("password").and_then(Value::as_str)
                && !p.is_empty()
            {
                w.password = p.to_owned();
            } else if url_changed {
                w.password.clear();
            }
            if let Some(b) = inner.get("allowSelfSigned").and_then(Value::as_bool) {
                w.allow_self_signed = b;
            }
        }
        test_wazuh_connection(&w).await
    }

    pub async fn resolve_tenants(&self, override_body: Option<Value>) -> Result<Value, AppError> {
        let mut wazuh_cfg = {
            let cfg = self.config.read().await;
            cfg.wazuh.clone()
        };
        let saved_url = wazuh_cfg.url.clone();
        let mut override_known: Vec<String> = Vec::new();
        if let Some(ov) = override_body.and_then(|v| v.as_object().cloned()) {
            let inner = ov.get("wazuh").and_then(Value::as_object).unwrap_or(&ov);
            let mut url_changed = false;
            if let Some(u) = inner.get("url").and_then(Value::as_str) {
                let clean = validate_http_url_optional(u, "Wazuh URL", false)?;
                url_changed = !clean.is_empty() && !same_url_origin(&saved_url, &clean);
                wazuh_cfg.url = clean;
            }
            if let Some(ip) = inner.get("indexPattern").and_then(Value::as_str)
                && !ip.trim().is_empty()
            {
                wazuh_cfg.index_pattern = ip.trim().to_owned();
            }
            if let Some(u) = inner.get("username").and_then(Value::as_str) {
                wazuh_cfg.username = u.trim().to_owned();
            }
            if let Some(p) = inner.get("password").and_then(Value::as_str)
                && !p.is_empty()
            {
                wazuh_cfg.password = p.to_owned();
            } else if url_changed {
                wazuh_cfg.password.clear();
            }
            if let Some(b) = inner.get("allowSelfSigned").and_then(Value::as_bool) {
                wazuh_cfg.allow_self_signed = b;
            }
            if let Some(tm) = inner
                .get("tenantMapping")
                .or_else(|| ov.get("tenantMapping"))
                .and_then(Value::as_object)
            {
                let mut map = BTreeMap::new();
                for (k, v) in tm {
                    if let Some(target) = v.as_str() {
                        let pk = k.trim();
                        let pt = target.trim();
                        if !pk.is_empty() && !pt.is_empty() {
                            map.insert(pk.to_owned(), pt.to_owned());
                        }
                    }
                }
                wazuh_cfg.tenant_mapping = map;
            }
            if let Some(arr) = ov.get("knownTenants").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let clean = s.trim().to_ascii_lowercase();
                        if !clean.is_empty() && clean != "unassigned" {
                            override_known.push(clean);
                        }
                    }
                }
            }
        }

        let mut merged: BTreeSet<String> = BTreeSet::new();
        let insert_tenant = |set: &mut BTreeSet<String>, raw: &str| {
            let clean = raw.trim().to_ascii_lowercase();
            if !clean.is_empty() && clean != "unassigned" {
                set.insert(clean);
            }
        };

        let existing_known: Vec<String> = {
            let cfg = self.config.read().await;
            for t in &cfg.known_tenants {
                insert_tenant(&mut merged, t);
            }
            for target in cfg.wazuh.tenant_mapping.values() {
                insert_tenant(&mut merged, target);
            }
            for rule in &cfg.exclusion_rules {
                insert_tenant(&mut merged, &rule.tenant);
            }
            cfg.known_tenants.clone()
        };

        for t in &override_known {
            insert_tenant(&mut merged, t);
        }
        for target in wazuh_cfg.tenant_mapping.values() {
            insert_tenant(&mut merged, target);
        }

        {
            let st = self.state.read().await;
            for g in &st.groups {
                insert_tenant(&mut merged, &g.tenant_mapped);
                for al in &g.alerts {
                    if let Some(t) = json_str(&al.raw_wazuh_alert, &["agent", "labels", "tenant"]) {
                        insert_tenant(&mut merged, t);
                    }
                    if let Some(gl) = json_str(&al.raw_wazuh_alert, &["agent", "labels", "group"])
                        && !gl.trim().eq_ignore_ascii_case("default")
                    {
                        insert_tenant(&mut merged, gl);
                    }
                }
            }
        }
        {
            let b24 = self.batch24h.read().await;
            for g in &b24.groups {
                insert_tenant(&mut merged, &g.tenant_mapped);
                for al in &g.alerts {
                    if let Some(t) = json_str(&al.raw_wazuh_alert, &["agent", "labels", "tenant"]) {
                        insert_tenant(&mut merged, t);
                    }
                    if let Some(gl) = json_str(&al.raw_wazuh_alert, &["agent", "labels", "group"])
                        && !gl.trim().eq_ignore_ascii_case("default")
                    {
                        insert_tenant(&mut merged, gl);
                    }
                }
            }
        }
        {
            let hist = self.case_history.read().await;
            for h in hist.iter() {
                insert_tenant(&mut merged, &h.tenant);
            }
        }

        let mut wazuh_checked = false;
        let mut wazuh_agents_scanned = 0usize;
        let mut unmatched_agents: Vec<String> = Vec::new();
        let mut warning: Option<String> = None;

        if !wazuh_cfg.url.trim().is_empty() {
            match discover_wazuh_tenants(&wazuh_cfg).await {
                Ok(disc) => {
                    wazuh_checked = true;
                    wazuh_agents_scanned = disc.agent_names.len();
                    for t in &disc.direct_tenants {
                        insert_tenant(&mut merged, t);
                    }
                    for g in &disc.group_labels {
                        insert_tenant(&mut merged, g);
                    }
                    let snapshot_known: Vec<String> = merged.iter().cloned().collect();
                    for raw in &disc.raw_alerts {
                        let resolved =
                            resolve_tenant(raw, &wazuh_cfg.tenant_mapping, &snapshot_known);
                        if resolved != "unassigned" {
                            insert_tenant(&mut merged, &resolved);
                        } else if let Some(name) = json_str(raw, &["agent", "name"])
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let owned = name.to_owned();
                            if !unmatched_agents.contains(&owned) && unmatched_agents.len() < 10 {
                                unmatched_agents.push(owned);
                            }
                        }
                    }
                }
                Err(err) => {
                    warning = Some(err.message);
                }
            }
        }

        let next_known: Vec<String> = merged.into_iter().collect();
        let prev_set: HashSet<String> = existing_known
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        let added_tenants: Vec<String> = next_known
            .iter()
            .filter(|t| !prev_set.contains(t.as_str()))
            .cloned()
            .collect();

        let (client_cfg, mapping_for_groups) = {
            let mut cfg = self.config.write().await;
            cfg.known_tenants = next_known.clone();
            cfg.wazuh.tenant_mapping = wazuh_cfg.tenant_mapping.clone();
            cfg.updated_at = Some(now_iso());
            self.save_config(&cfg).await?;
            (ClientServerConfig::from(&*cfg), cfg.wazuh.tenant_mapping.clone())
        };

        let mut reassigned_groups = 0usize;
        let mut queue_changed = false;
        {
            let mut st = self.state.write().await;
            for g in &mut st.groups {
                if let Some(first_alert) = g.alerts.first() {
                    let next_t = resolve_tenant(
                        &first_alert.raw_wazuh_alert,
                        &mapping_for_groups,
                        &next_known,
                    );
                    if next_t != "unassigned" && next_t != g.tenant_mapped {
                        g.tenant_mapped = next_t;
                        reassigned_groups += 1;
                        queue_changed = true;
                    }
                }
            }
            if queue_changed {
                self.save_state(&st).await;
            }
        }

        let mut b24_changed = false;
        {
            let mut b24 = self.batch24h.write().await;
            for g in &mut b24.groups {
                if let Some(first_alert) = g.alerts.first() {
                    let next_t = resolve_tenant(
                        &first_alert.raw_wazuh_alert,
                        &mapping_for_groups,
                        &next_known,
                    );
                    if next_t != "unassigned" && next_t != g.tenant_mapped {
                        g.tenant_mapped = next_t;
                        reassigned_groups += 1;
                        b24_changed = true;
                    }
                }
            }
            if b24_changed {
                self.save_batch24h(&b24).await;
            }
        }

        if queue_changed {
            self.emit_state_event().await;
        }
        if b24_changed {
            self.emit_batch24h_event().await;
        }

        Ok(json!({
            "ok": true,
            "config": client_cfg,
            "knownTenants": next_known,
            "addedTenants": added_tenants,
            "discoveredCount": next_known.len(),
            "reassignedGroups": reassigned_groups,
            "wazuhChecked": wazuh_checked,
            "wazuhAgentsScanned": wazuh_agents_scanned,
            "unmatchedAgents": unmatched_agents,
            "warning": warning,
        }))
    }

    pub async fn test_ollama(
        &self,
        override_cfg: Option<Value>,
    ) -> Result<TestOllamaResult, AppError> {
        let mut o = self.config.read().await.ollama.clone();
        if let Some(ov) = override_cfg.and_then(|v| v.as_object().cloned()) {
            let inner = ov.get("ollama").and_then(Value::as_object).unwrap_or(&ov);
            if let Some(u) = inner.get("baseUrl").and_then(Value::as_str) {
                let clean = validate_http_url_optional(u, "Ollama URL", false)?;
                if !clean.is_empty() {
                    o.base_url = clean;
                }
            }
            if let Some(m) = inner.get("model").and_then(Value::as_str)
                && !m.trim().is_empty()
            {
                o.model = m.trim().to_owned();
            }
        }
        self.ollama.test_connection(&o).await
    }

    pub async fn prime_ip_intel_cache(&self, entries: Vec<IpIntelSummary>) {
        let ttl_sec = self.config.read().await.ip_intel.cache_ttl_sec;
        self.ip_intel.prime_cache(entries, ttl_sec).await;
    }

    pub async fn test_ip_intel(
        &self,
        override_cfg: Option<Value>,
    ) -> Result<TestIpIntelResult, AppError> {
        let mut c = self.config.read().await.ip_intel.clone();
        let saved_pg_host = c.pg_host.clone();
        let saved_pg_port = c.pg_port;
        if let Some(ov) = override_cfg.and_then(|v| v.as_object().cloned()) {
            let inner = ov.get("ipIntel").and_then(Value::as_object).unwrap_or(&ov);
            if let Some(v) = inner.get("enabled").and_then(Value::as_bool) {
                c.enabled = v;
            }
            if let Some(v) = inner.get("mode").and_then(Value::as_str) {
                let norm = v.trim().to_ascii_lowercase();
                if matches!(norm.as_str(), "sidecar" | "postgres") {
                    c.mode = norm;
                }
            }
            if let Some(v) = inner.get("sidecarUrl").and_then(Value::as_str) {
                c.sidecar_url = validate_http_url_optional(v, "IP Intel Sidecar URL", false)?;
            }
            if let Some(v) = inner.get("pgHost").and_then(Value::as_str) {
                c.pg_host = v.trim().to_owned();
            }
            if let Some(v) = inner.get("pgPort").and_then(Value::as_u64) {
                c.pg_port = (v as u16).max(1);
            }
            if let Some(v) = inner.get("pgDatabase").and_then(Value::as_str) {
                c.pg_database = v.trim().to_owned();
            }
            if let Some(v) = inner.get("pgUser").and_then(Value::as_str) {
                c.pg_user = v.trim().to_owned();
            }
            let pg_changed =
                !same_pg_endpoint(&saved_pg_host, saved_pg_port, &c.pg_host, c.pg_port);
            if let Some(v) = inner.get("pgPassword").and_then(Value::as_str)
                && !v.is_empty()
            {
                c.pg_password = v.to_owned();
            } else if pg_changed {
                c.pg_password.clear();
            }
            if let Some(v) = inner.get("pgSslMode").and_then(Value::as_str) {
                let norm = v.trim().to_ascii_lowercase();
                if matches!(norm.as_str(), "disable" | "prefer" | "require") {
                    c.pg_ssl_mode = norm;
                }
            }
            if let Some(v) = inner.get("queryTimeoutSec").and_then(Value::as_u64) {
                c.query_timeout_sec = v.clamp(1, 30);
            }
        }
        self.ip_intel.test_connection(&c).await
    }

    pub async fn test_misp(&self, override_cfg: Option<Value>) -> Result<TestMispResult, AppError> {
        let mut cfg = self.config.read().await.pre_scoring.clone();
        let saved_misp_url = cfg.misp_url.clone();
        if let Some(ov) = override_cfg.and_then(|v| v.as_object().cloned()) {
            let inner = ov
                .get("preScoring")
                .and_then(Value::as_object)
                .unwrap_or(&ov);
            let mut url_changed = false;
            if let Some(v) = inner.get("mispUrl").and_then(Value::as_str) {
                let clean = validate_http_url_optional(v, "MISP URL", false)?;
                url_changed = !clean.is_empty() && !same_url_origin(&saved_misp_url, &clean);
                cfg.misp_url = clean;
            }
            if let Some(v) = inner.get("mispApiKey").and_then(Value::as_str)
                && !v.trim().is_empty()
            {
                cfg.misp_api_key = v.trim().to_owned();
            } else if url_changed {
                cfg.misp_api_key.clear();
            }
            if let Some(v) = inner.get("mispAllowSelfSigned").and_then(Value::as_bool) {
                cfg.misp_allow_self_signed = v;
            }
        }
        self.misp.test_connection(&cfg).await
    }

    pub async fn enrich_existing_groups_ip_intel(&self) -> Result<Value, AppError> {
        let cfg = self.config.read().await.clone();
        if !cfg.ip_intel.enabled {
            return Err(AppError::bad_request(
                "Integrasi IP Intel belum diaktifkan di Pengaturan.",
            ));
        }

        let mut all_ips: Vec<String> = Vec::new();
        {
            let st = self.state.read().await;
            for g in &st.groups {
                all_ips.extend(g.source_ips.iter().cloned());
            }
        }
        {
            let b = self.batch24h.read().await;
            for g in &b.groups {
                all_ips.extend(g.source_ips.iter().cloned());
            }
        }

        let intel_map = self.ip_intel.lookup_ips(&cfg.ip_intel, &all_ips).await;
        let mut updated_queue_groups = 0usize;
        if !intel_map.is_empty() {
            let mut st = self.state.write().await;
            for g in &mut st.groups {
                let incoming: Vec<IpIntelSummary> = g
                    .source_ips
                    .iter()
                    .filter_map(|ip| intel_map.get(ip).cloned())
                    .collect();
                if !incoming.is_empty() {
                    g.ip_intel = merge_ip_intel_lists(&g.ip_intel, &incoming);
                    updated_queue_groups += 1;
                }
            }
            self.save_state(&st).await;
        }

        let mut updated_batch_groups = 0usize;
        if !intel_map.is_empty() {
            let mut b = self.batch24h.write().await;
            for g in &mut b.groups {
                let incoming: Vec<IpIntelSummary> = g
                    .source_ips
                    .iter()
                    .filter_map(|ip| intel_map.get(ip).cloned())
                    .collect();
                if !incoming.is_empty() {
                    g.ip_intel = merge_ip_intel_lists(&g.ip_intel, &incoming);
                    updated_batch_groups += 1;
                }
            }
            self.save_batch24h(&b).await;
        }

        self.emit_state_event().await;
        self.emit_batch24h_event().await;
        let snap = self.get_queue_snapshot(QueueFilters::default()).await;
        Ok(json!({
            "ok": true,
            "enrichedIps": intel_map.len(),
            "updatedQueueGroups": updated_queue_groups,
            "updatedBatchGroups": updated_batch_groups,
            "snapshot": snap,
        }))
    }

    pub async fn test_diptera(
        &self,
        url_override: Option<&str>,
        workspace_override: Option<&str>,
        request_host: Option<&str>,
    ) -> Result<Value, AppError> {
        let cfg = self.config.read().await.diptera.clone();
        let raw_input = url_override.unwrap_or(&cfg.url);
        let raw_url = validate_http_url_optional(raw_input, "Diptera URL", true)?;
        if raw_url.is_empty() {
            return Err(AppError::bad_request("URL Diptera belum dikonfigurasi."));
        }
        let resolved_url = resolve_dynamic_diptera_url(&raw_url, request_host);
        let ws = workspace_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cfg.default_workspace);
        let started = now_ms();
        let health_url = format!("{resolved_url}/api/health");
        let fallback_url = format!("{resolved_url}/healthz");

        let resp = match request_json(&health_url, reqwest::Method::GET, None, false, 8_000, None)
            .await
        {
            Ok(r) => r,
            Err(_) => {
                request_json(&fallback_url, reqwest::Method::GET, None, false, 8_000, None).await?
            }
        };

        Ok(json!({
            "ok": true,
            "url": resolved_url,
            "workspace": ws,
            "status": resp.0,
            "latencyMs": (now_ms() - started).max(0),
            "details": resp.1
        }))
    }

    fn build_worker_status_snapshot(
        cfg: &ServerConfig,
        st: &TriageState,
        unanalyzed_count: usize,
    ) -> WorkerStatusSnapshot {
        WorkerStatusSnapshot {
            running: st.worker_status.running,
            phase: st.worker_status.phase.clone(),
            phase_message: st.worker_status.phase_message.clone(),
            ai_active: cfg.ai_enabled,
            ai_model: cfg.ollama.model.clone(),
            active_tenant: st.worker_status.active_tenant.clone(),
            fetched_count: st.worker_status.fetched_count,
            skipped_seen_count: st.worker_status.skipped_seen_count,
            excluded_count: st.worker_status.excluded_count,
            candidate_count: st.worker_status.candidate_count,
            analyzed_count: st.worker_status.analyzed_count,
            processed_chunks: st.worker_status.processed_chunks,
            total_chunks: st.worker_status.total_chunks,
            last_duration_ms: st.worker_status.last_duration_ms,
            last_poll_at: st.worker_status.last_poll_at.clone(),
            last_success_at: st.worker_status.last_success_at.clone(),
            last_error: st.worker_status.last_error.clone(),
            last_batch_count: st.worker_status.last_batch_count,
            last_excluded_count: st.worker_status.last_excluded_count,
            last_analyzed_count: st.worker_status.last_analyzed_count,
            pre_direct_count: st.worker_status.pre_direct_count,
            pre_dropped_count: st.worker_status.pre_dropped_count,
            embedding_dedup_saved: st.worker_status.embedding_dedup_saved,
            lane_routing_active: cfg.lane_routing.enabled,
            diverted_a_count: st.worker_status.diverted_a_count,
            diverted_b_count: st.worker_status.diverted_b_count,
            lane_1_count: st.worker_status.lane_1_count,
            lane_2_count: st.worker_status.lane_2_count,
            lane_3_count: st.worker_status.lane_3_count,
            lane_4_count: st.worker_status.lane_4_count,
            lane_groups_count: st.worker_status.lane_groups_count,
            next_poll_at: st.worker_status.next_poll_at.clone(),
            worker_enabled: cfg.worker_enabled,
            ai_enabled: cfg.ai_enabled,
            worker_paused_at: st.worker_paused_at.clone(),
            unanalyzed_count,
            ollama_configured: !cfg.ollama.base_url.trim().is_empty()
                && !cfg.ollama.model.trim().is_empty(),
            wazuh_configured: !cfg.wazuh.url.trim().is_empty(),
        }
    }

    pub async fn get_worker_status(&self) -> WorkerStatusSnapshot {
        let cfg = self.config.read().await;
        let st = self.state.read().await;
        let unanalyzed_count = st.groups.iter().filter(|g| g.unanalyzed).count();
        Self::build_worker_status_snapshot(&cfg, &st, unanalyzed_count)
    }

    fn compact_groups(mut groups: Vec<TriageGroup>) -> Vec<TriageGroup> {
        for g in &mut groups {
            g.alert_count = g.alert_count.max(g.alerts.len());
            g.alerts.clear();
            g.alerts.shrink_to_fit();
        }
        groups
    }

    pub async fn get_overview(&self) -> TriageOverviewResponse {
        let cfg = self.config.read().await;
        let st = self.state.read().await;
        let b = self.batch24h.read().await;
        let hist_count = self.case_history.read().await.len();
        let eval_count = self.evaluations.read().await.len();

        let counts = summarize_counts(&st.groups);
        let batch24h_counts = summarize_counts(&b.groups);
        let unanalyzed_count = st.groups.iter().filter(|g| g.unanalyzed).count();
        let enabled_ex = cfg.exclusion_rules.iter().filter(|r| r.enabled).count();

        let mut tenants_set: HashSet<String> = HashSet::new();
        for t in &cfg.known_tenants {
            if !t.is_empty() {
                tenants_set.insert(t.to_ascii_lowercase());
            }
        }
        for g in st.groups.iter().chain(b.groups.iter()) {
            if !g.tenant_mapped.is_empty() {
                tenants_set.insert(g.tenant_mapped.to_ascii_lowercase());
            }
        }
        let mut tenants: Vec<String> = tenants_set.into_iter().collect();
        tenants.sort();

        let ws = Self::build_worker_status_snapshot(&cfg, &st, unanalyzed_count);

        TriageOverviewResponse {
            ok: true,
            worker_enabled: cfg.worker_enabled,
            ai_enabled: cfg.ai_enabled,
            worker_paused_at: st.worker_paused_at.clone(),
            worker_status: ws,
            counts,
            batch24h_counts,
            batch24h_running: b.job.running,
            tenants,
            history_count: hist_count,
            exclusion_rules_count: cfg.exclusion_rules.len(),
            enabled_exclusion_rules_count: enabled_ex,
            evaluations_count: eval_count,
        }
    }

    async fn get_queue_snapshot_inner(&self, filters: QueueFilters, compact: bool) -> QueueSnapshot {
        let cfg = self.config.read().await;
        let st = self.state.read().await;
        let hist_count = self.case_history.read().await.len();

        let counts = summarize_counts(&st.groups);
        let unanalyzed_count = st.groups.iter().filter(|g| g.unanalyzed).count();
        let unanalyzed_reasons = summarize_unanalyzed_reasons(&st.groups);

        let mut tenants_set: HashSet<String> = HashSet::new();
        for t in &cfg.known_tenants {
            if !t.is_empty() {
                tenants_set.insert(t.to_ascii_lowercase());
            }
        }
        for g in &st.groups {
            if !g.tenant_mapped.is_empty() {
                tenants_set.insert(g.tenant_mapped.to_ascii_lowercase());
            }
        }
        let mut tenants: Vec<String> = tenants_set.into_iter().collect();
        tenants.sort();

        let filtered_groups = filter_and_sort_groups(&st.groups, &filters);
        let groups = if compact {
            Self::compact_groups(filtered_groups)
        } else {
            filtered_groups
        };
        let enabled_ex = cfg.exclusion_rules.iter().filter(|r| r.enabled).count();
        let ws = Self::build_worker_status_snapshot(&cfg, &st, unanalyzed_count);

        QueueSnapshot {
            ok: true,
            worker_enabled: cfg.worker_enabled,
            ai_enabled: cfg.ai_enabled,
            worker_paused_at: st.worker_paused_at.clone(),
            unanalyzed_count,
            unanalyzed_reasons,
            worker_status: ws,
            watermark_timestamp: st.watermark_timestamp.clone(),
            counts,
            tenants,
            groups,
            history_count: hist_count,
            exclusion_rules_count: cfg.exclusion_rules.len(),
            enabled_exclusion_rules_count: enabled_ex,
        }
    }

    pub async fn get_queue_snapshot(&self, filters: QueueFilters) -> QueueSnapshot {
        self.get_queue_snapshot_inner(filters, false).await
    }

    pub async fn get_queue_snapshot_compact(&self, filters: QueueFilters) -> QueueSnapshot {
        self.get_queue_snapshot_inner(filters, true).await
    }

    async fn get_batch24h_snapshot_inner(
        &self,
        filters: QueueFilters,
        compact: bool,
    ) -> Batch24hSnapshot {
        let cfg = self.config.read().await;
        let b = self.batch24h.read().await;
        let counts = summarize_counts(&b.groups);
        let unanalyzed_count = b.groups.iter().filter(|g| g.unanalyzed).count();
        let unanalyzed_reasons = summarize_unanalyzed_reasons(&b.groups);

        let mut tenants_set: HashSet<String> = HashSet::new();
        for g in &b.groups {
            if !g.tenant_mapped.is_empty() {
                tenants_set.insert(g.tenant_mapped.to_ascii_lowercase());
            }
        }
        let mut tenants: Vec<String> = tenants_set.into_iter().collect();
        tenants.sort();

        let filtered_groups = filter_and_sort_groups(&b.groups, &filters);
        let groups = if compact {
            Self::compact_groups(filtered_groups)
        } else {
            filtered_groups
        };

        Batch24hSnapshot {
            ok: true,
            worker_enabled: cfg.worker_enabled,
            ai_enabled: cfg.ai_enabled,
            unanalyzed_count,
            unanalyzed_reasons,
            job: b.job.clone(),
            counts,
            tenants,
            groups,
        }
    }

    pub async fn get_batch24h_snapshot(&self, filters: QueueFilters) -> Batch24hSnapshot {
        self.get_batch24h_snapshot_inner(filters, false).await
    }

    pub async fn get_batch24h_snapshot_compact(&self, filters: QueueFilters) -> Batch24hSnapshot {
        self.get_batch24h_snapshot_inner(filters, true).await
    }

    pub async fn get_group_detail(
        &self,
        group_id: &str,
        source: &str,
    ) -> Result<GroupDetailResponse, AppError> {
        let gid = group_id.trim();
        if gid.is_empty() {
            return Err(AppError::with_status(400, "groupId wajib diisi."));
        }
        let src = source.trim().to_ascii_lowercase();
        if src == "batch24h" {
            let b = self.batch24h.read().await;
            if let Some(grp) = b.groups.iter().find(|g| g.group_id == gid) {
                return Ok(GroupDetailResponse {
                    ok: true,
                    source: "batch24h".into(),
                    group: grp.clone(),
                });
            }
            return Err(AppError::with_status(
                404,
                "Grup Batch 24 Jam tidak ditemukan.",
            ));
        }

        if src != "batch24h" {
            let st = self.state.read().await;
            if let Some(grp) = st.groups.iter().find(|g| g.group_id == gid) {
                return Ok(GroupDetailResponse {
                    ok: true,
                    source: "queue".into(),
                    group: grp.clone(),
                });
            }
        }

        if src.is_empty() || src == "auto" {
            let b = self.batch24h.read().await;
            if let Some(grp) = b.groups.iter().find(|g| g.group_id == gid) {
                return Ok(GroupDetailResponse {
                    ok: true,
                    source: "batch24h".into(),
                    group: grp.clone(),
                });
            }
        }

        Err(AppError::with_status(404, "Grup triage tidak ditemukan."))
    }

    pub async fn get_triage_stats(&self) -> TriageStatsResponse {
        let cfg = self.config.read().await;
        let st = self.state.read().await;
        let hist = self.case_history.read().await;
        let worker_status = self.get_worker_status().await;

        let mut tp_bucket = VerdictStatBucket {
            groups: 0,
            alerts: 0,
        };
        let mut rev_bucket = VerdictStatBucket {
            groups: 0,
            alerts: 0,
        };
        let mut fp_bucket = VerdictStatBucket {
            groups: 0,
            alerts: 0,
        };

        let mut tenant_map: BTreeMap<String, TenantStatRow> = BTreeMap::new();
        fn ensure_tenant_row<'a>(
            map: &'a mut BTreeMap<String, TenantStatRow>,
            name: &str,
        ) -> &'a mut TenantStatRow {
            let key = name.trim().to_ascii_lowercase();
            map.entry(key.clone()).or_insert_with(|| TenantStatRow {
                tenant: key,
                active_groups: 0,
                active_alerts: 0,
                tp_alerts: 0,
                review_alerts: 0,
                fp_alerts: 0,
                cases_created: 0,
                case_alerts: 0,
                exclusion_rules: 0,
            })
        }

        for kt in &cfg.known_tenants {
            if !kt.trim().is_empty() {
                ensure_tenant_row(&mut tenant_map, kt);
            }
        }
        for r in &cfg.exclusion_rules {
            if !r.tenant.trim().is_empty() {
                ensure_tenant_row(&mut tenant_map, &r.tenant).exclusion_rules += 1;
            }
        }

        let mut active_queue_alerts = 0usize;
        for g in &st.groups {
            let cnt = g.alert_count.max(g.alerts.len());
            active_queue_alerts += cnt;
            let tkey = if g.tenant_mapped.trim().is_empty() {
                "unassigned".to_owned()
            } else {
                g.tenant_mapped.trim().to_ascii_lowercase()
            };
            let row = ensure_tenant_row(&mut tenant_map, &tkey);
            row.active_groups += 1;
            row.active_alerts += cnt;

            match g.verdict.as_str() {
                "TRUE_POSITIVE" => {
                    tp_bucket.groups += 1;
                    tp_bucket.alerts += cnt;
                    row.tp_alerts += cnt;
                }
                "FALSE_POSITIVE" => {
                    fp_bucket.groups += 1;
                    fp_bucket.alerts += cnt;
                    row.fp_alerts += cnt;
                }
                _ => {
                    rev_bucket.groups += 1;
                    rev_bucket.alerts += cnt;
                    row.review_alerts += cnt;
                }
            }
        }

        let mut case_alerts = 0usize;
        for h in hist.iter() {
            case_alerts += h.alert_count;
            let tkey = if h.tenant.trim().is_empty() {
                "unassigned".to_owned()
            } else {
                h.tenant.trim().to_ascii_lowercase()
            };
            let row = ensure_tenant_row(&mut tenant_map, &tkey);
            row.cases_created += 1;
            row.case_alerts += h.alert_count;
        }

        let mut rule_hits: HashMap<String, ExcludedRuleHit> = HashMap::new();
        for entry in st.excluded_alert_map.values() {
            let key = if entry.rule_id.is_empty() {
                entry.rule_label.clone()
            } else {
                entry.rule_id.clone()
            };
            let hit = rule_hits.entry(key).or_insert_with(|| {
                let tenant = cfg
                    .exclusion_rules
                    .iter()
                    .find(|r| r.id == entry.rule_id)
                    .map(|r| r.tenant.clone())
                    .unwrap_or_default();
                ExcludedRuleHit {
                    rule_id: entry.rule_id.clone(),
                    rule_label: entry.rule_label.clone(),
                    tenant,
                    count: 0,
                    last_at: entry.at.clone(),
                }
            });
            hit.count += 1;
            if let Some(ref at) = entry.at
                && hit.last_at.as_ref().is_none_or(|cur| at > cur)
            {
                hit.last_at = Some(at.clone());
            }
        }
        let mut top_excluded_rules: Vec<ExcludedRuleHit> = rule_hits.into_values().collect();
        top_excluded_rules.sort_by_key(|a| std::cmp::Reverse(a.count));
        top_excluded_rules.truncate(10);

        let excluded_alerts = st.excluded_alert_map.len();
        let pre_dropped_alerts: usize = st.pre_dropped_summary.values().map(|e| e.count).sum();
        let mut pre_dropped_entries: Vec<PreDroppedEntry> = st
            .pre_dropped_summary
            .values()
            .cloned()
            .map(|mut e| {
                e.sample_count = e.sample_alerts.len().max(e.sample_count);
                e.sample_alerts.clear();
                e
            })
            .collect();
        pre_dropped_entries.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        pre_dropped_entries.truncate(100);

        let embedding_dedup_saved_total: usize = st
            .embedding_dedup_summary
            .values()
            .map(|e| e.merged_candidates)
            .sum();
        let mut embedding_dedup_entries: Vec<EmbeddingDedupEntry> = st
            .embedding_dedup_summary
            .values()
            .cloned()
            .map(|mut e| {
                e.sample_count = e.sample_alerts.len().max(e.sample_count);
                e.sample_alerts.clear();
                e
            })
            .collect();
        embedding_dedup_entries.sort_by(|a, b| {
            b.merged_candidates
                .cmp(&a.merged_candidates)
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.merged_rule_id.cmp(&b.merged_rule_id))
        });
        embedding_dedup_entries.truncate(100);

        let mut diverted_vuln_groups: Vec<DivertedGroupEntry> = st
            .diverted_vuln_groups
            .values()
            .cloned()
            .map(|mut e| {
                e.sample_count = e.sample_alerts.len().max(e.sample_count);
                e.sample_alerts.clear();
                e
            })
            .collect();
        diverted_vuln_groups.sort_by(|a, b| {
            b.bucket_label
                .cmp(&a.bucket_label)
                .then_with(|| b.alert_count.cmp(&a.alert_count))
                .then_with(|| a.agent.cmp(&b.agent))
        });
        diverted_vuln_groups.truncate(150);

        let mut diverted_agent_health_groups: Vec<DivertedGroupEntry> = st
            .diverted_agent_health_groups
            .values()
            .cloned()
            .map(|mut e| {
                e.sample_count = e.sample_alerts.len().max(e.sample_count);
                e.sample_alerts.clear();
                e
            })
            .collect();
        diverted_agent_health_groups.sort_by(|a, b| {
            b.bucket_label
                .cmp(&a.bucket_label)
                .then_with(|| b.alert_count.cmp(&a.alert_count))
                .then_with(|| a.agent.cmp(&b.agent))
        });
        diverted_agent_health_groups.truncate(150);

        let mut lane_daily_stats: Vec<LaneDailyStat> =
            st.lane_daily_stats.values().cloned().collect();
        lane_daily_stats.sort_by(|a, b| b.date.cmp(&a.date));
        lane_daily_stats.truncate(MAX_LANE_DAILY_DAYS);

        let dismissed_alerts = st.dismissed_alert_ids.len();
        let ai_triaged_alerts = active_queue_alerts + case_alerts + dismissed_alerts;
        let total_handled_alerts = ai_triaged_alerts + excluded_alerts + pre_dropped_alerts;
        let active_exclusion_rules = cfg.exclusion_rules.iter().filter(|r| r.enabled).count();

        let mut per_tenant: Vec<TenantStatRow> = tenant_map.into_values().collect();
        per_tenant.sort_by(|a, b| {
            b.active_alerts
                .cmp(&a.active_alerts)
                .then(a.tenant.cmp(&b.tenant))
        });

        TriageStatsResponse {
            ok: true,
            summary: StatsSummary {
                total_handled_alerts,
                ai_triaged_alerts,
                excluded_alerts,
                pre_dropped_alerts,
                embedding_dedup_saved_total,
                case_alerts,
                cases_created: hist.len(),
                dismissed_alerts,
                active_queue_groups: st.groups.len(),
                active_queue_alerts,
                active_exclusion_rules,
                total_exclusion_rules: cfg.exclusion_rules.len(),
            },
            verdicts: StatsVerdicts {
                true_positive: tp_bucket,
                needs_review: rev_bucket,
                false_positive: fp_bucket,
            },
            per_tenant,
            top_excluded_rules,
            pre_dropped_entries,
            embedding_dedup_entries,
            lane_routing_enabled: cfg.lane_routing.enabled,
            diverted_vuln_groups,
            diverted_agent_health_groups,
            lane_daily_stats,
            worker_enabled: cfg.worker_enabled,
            ai_enabled: cfg.ai_enabled,
            worker_status,
            watermark_timestamp: st.watermark_timestamp.clone(),
        }
    }

    pub async fn get_live_feed(&self, query: LiveFeedQuery) -> Result<LiveFeedResponse, AppError> {
        let cfg = self.config.read().await.clone();
        if cfg.wazuh.url.trim().is_empty() {
            return Err(AppError::bad_request(
                "Wazuh Indexer URL belum dikonfigurasi.",
            ));
        }

        let now_val = now_ms();
        let raw_range = query.range.trim().to_ascii_lowercase();
        let scope = if query.scope.trim().is_empty() {
            "watermark".to_owned()
        } else {
            query.scope.trim().to_ascii_lowercase()
        };

        let watermark_ts = self.state.read().await.watermark_timestamp.clone();
        let (since_iso, until_iso, inclusive_since, resolved_range) =
            if !query.from.trim().is_empty() {
                let f_ms = parse_iso_ms(query.from.trim())
                    .ok_or_else(|| AppError::bad_request("Parameter 'from' tidak valid."))?;
                let t_ms = if query.to.trim().is_empty() {
                    now_val
                } else {
                    parse_iso_ms(query.to.trim())
                        .ok_or_else(|| AppError::bad_request("Parameter 'to' tidak valid."))?
                };
                (
                    Some(format_ms_iso(f_ms)),
                    Some(format_ms_iso(t_ms)),
                    true,
                    "custom".to_owned(),
                )
            } else if !raw_range.is_empty()
                && let Some(span_ms) = poll_range_ms(&raw_range)
            {
                (
                    Some(format_ms_iso(now_val - span_ms)),
                    Some(format_ms_iso(now_val)),
                    true,
                    raw_range,
                )
            } else if (scope == "watermark" || scope == "since_watermark")
                && let Some(ref wm) = watermark_ts
            {
                (
                    Some(wm.clone()),
                    Some(format_ms_iso(now_val)),
                    true,
                    "watermark".to_owned(),
                )
            } else {
                let fallback_range = if raw_range.is_empty() {
                    "1h".to_owned()
                } else {
                    raw_range
                };
                let span_ms = poll_range_ms(&fallback_range).unwrap_or(60 * 60_000);
                (
                    Some(format_ms_iso(now_val - span_ms)),
                    Some(format_ms_iso(now_val)),
                    true,
                    fallback_range,
                )
            };

        let (min_level, max_level) = severity_bounds(
            &cfg.wazuh.severity_preset,
            cfg.wazuh.min_rule_level,
            cfg.wazuh.max_rule_level,
        );
        let size = query.size.unwrap_or(500);

        let wazuh_res = query_wazuh_alerts(
            &cfg.wazuh,
            QueryWazuhParams {
                since_iso: since_iso.clone(),
                until_iso: until_iso.clone(),
                inclusive_since,
                size,
                min_level,
                max_level,
                sort_order: "desc".into(),
            },
        )
        .await?;

        let st = self.state.read().await;
        let dismissed_set: HashSet<&str> =
            st.dismissed_alert_ids.iter().map(String::as_str).collect();
        let case_set: HashSet<&str> =
            st.case_created_alert_ids.iter().map(String::as_str).collect();

        let mut alert_to_group: HashMap<&str, (&str, &str, bool)> = HashMap::new();
        for g in &st.groups {
            for a in &g.alerts {
                alert_to_group.insert(
                    a.alert_id.as_str(),
                    (g.group_id.as_str(), g.verdict.as_str(), g.unanalyzed),
                );
            }
        }

        let tenant_filter = query.tenant.trim().to_ascii_lowercase();
        let status_filter = query.status.trim().to_ascii_lowercase();
        let q_filter = query.q.trim().to_ascii_lowercase();

        let mut items = Vec::with_capacity(wazuh_res.hits.len());
        let raw_count = wazuh_res.hits.len();
        for hit in wazuh_res.hits {
            let raw = &hit.raw_wazuh_alert;
            let aid = &hit.alert_id;
            let tenant = resolve_tenant(raw, &cfg.wazuh.tenant_mapping, &cfg.known_tenants);
            let agent_name = json_str(raw, &["agent", "name"]).unwrap_or("").to_owned();
            let agent_id = json_scalar_string(raw, &["agent", "id"]).unwrap_or_default();
            let rule_id = json_scalar_string(raw, &["rule", "id"]).unwrap_or_default();
            let rule_level = raw
                .get("rule")
                .and_then(|r| r.get("level"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let rule_desc = json_str(raw, &["rule", "description"])
                .unwrap_or("")
                .to_owned();
            let src_ip = extract_src_ip(raw);
            let path = extract_path_candidates(raw).into_iter().next().unwrap_or_default();
            let http_status = extract_http_status(raw);
            let full_log = json_str(raw, &["full_log"]).unwrap_or("").to_owned();
            let timestamp = extract_alert_timestamp(raw);

            let (status_code, status_label, group_id) = if case_set.contains(aid.as_str()) {
                ("case_created".to_owned(), "Case Created".to_owned(), None)
            } else if dismissed_set.contains(aid.as_str()) {
                ("dismissed".to_owned(), "Dismissed".to_owned(), None)
            } else if let Some(&(gid, verdict, unanalyzed)) = alert_to_group.get(aid.as_str()) {
                if unanalyzed {
                    (
                        "queued_unanalyzed".to_owned(),
                        "Queued (Unanalyzed)".to_owned(),
                        Some(gid.to_owned()),
                    )
                } else {
                    let (code, lbl) = match verdict {
                        "TRUE_POSITIVE" => ("triaged_tp", "TRUE POSITIVE"),
                        "FALSE_POSITIVE" => ("triaged_fp", "FALSE POSITIVE"),
                        _ => ("triaged_review", "NEEDS REVIEW"),
                    };
                    (code.to_owned(), lbl.to_owned(), Some(gid.to_owned()))
                }
            } else if let Some(entry) = st.excluded_alert_map.get(aid) {
                (
                    "excluded".to_owned(),
                    format!("Excluded ({})", entry.rule_label),
                    None,
                )
            } else {
                let ex = evaluate_exclusions(raw, &cfg.exclusion_rules, &tenant);
                if ex.excluded {
                    (
                        "excluded".to_owned(),
                        format!("Excluded ({})", ex.rule_label),
                        None,
                    )
                } else {
                    ("pending".to_owned(), "Belum Diproses".to_owned(), None)
                }
            };

            if !tenant_filter.is_empty() && tenant.to_ascii_lowercase() != tenant_filter {
                continue;
            }
            if !status_filter.is_empty() && status_code != status_filter {
                continue;
            }
            if !q_filter.is_empty() {
                let hay = format!(
                    "{aid} {tenant} {agent_name} {rule_id} {rule_desc} {src_ip} {path} {full_log}"
                )
                .to_ascii_lowercase();
                if !hay.contains(&q_filter) {
                    continue;
                }
            }

            items.push(LiveFeedItem {
                alert_id: aid.clone(),
                timestamp,
                tenant,
                agent_name,
                agent_id,
                rule_id,
                rule_level,
                severity_label: severity_label(rule_level).to_owned(),
                rule_description: rule_desc,
                src_ip,
                path,
                http_status,
                full_log,
                status_code,
                status_label,
                group_id,
                raw_wazuh_alert: hit.raw_wazuh_alert,
            });
        }

        let displayed_count = items.len();
        Ok(LiveFeedResponse {
            ok: true,
            total_hits: wazuh_res.total_hits,
            raw_count,
            displayed_count,
            parity_match: raw_count >= wazuh_res.total_hits || wazuh_res.total_hits == 0,
            scope,
            range: resolved_range,
            window: PollWindow {
                since_iso,
                until_iso,
            },
            watermark_timestamp: watermark_ts,
            fetched_at: now_iso(),
            items,
        })
    }

    pub async fn control_worker(
        self: &Arc<Self>,
        body: Value,
    ) -> Result<Value, AppError> {
        let act = body
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        match act.as_str() {
            "start" | "resume" => {
                let cfg = self.update_config(json!({ "workerEnabled": true })).await?;
                let snap = self.get_queue_snapshot(QueueFilters::default()).await;
                Ok(json!({ "ok": true, "config": cfg, "snapshot": snap }))
            }
            "pause" | "stop" => {
                let cfg = self.update_config(json!({ "workerEnabled": false })).await?;
                let snap = self.get_queue_snapshot(QueueFilters::default()).await;
                Ok(json!({ "ok": true, "config": cfg, "snapshot": snap }))
            }
            "ai_on" | "ai_enable" => {
                let cfg = self.update_config(json!({ "aiEnabled": true })).await?;
                let snap = self.get_queue_snapshot(QueueFilters::default()).await;
                Ok(json!({ "ok": true, "config": cfg, "snapshot": snap }))
            }
            "ai_off" | "ai_disable" => {
                let cfg = self.update_config(json!({ "aiEnabled": false })).await?;
                let snap = self.get_queue_snapshot(QueueFilters::default()).await;
                Ok(json!({ "ok": true, "config": cfg, "snapshot": snap }))
            }
            "poll_now" | "poll_once" | "poll" => {
                let input: PollOnceInput = serde_json::from_value(body).unwrap_or_default();
                self.poll_once(input).await
            }
            "catch_up" | "resume_catch_up" => {
                let mut input: CatchUpInput =
                    serde_json::from_value(body).unwrap_or_default();
                if act == "resume_catch_up" {
                    input.enable_worker = Some(true);
                }
                self.catch_up_gap(input).await
            }
            "reanalyze_ai" | "reanalyze" => {
                let input: ReanalyzeInput = serde_json::from_value(body).unwrap_or_default();
                self.reanalyze_unanalyzed(input).await
            }
            "cancel" | "cancel_poll" | "abort" => Ok(self.cancel_active_poll().await),
            _ => Err(AppError::bad_request(
                "Aksi worker harus start, pause, poll_now, catch_up, resume_catch_up, reanalyze_ai, cancel, ai_on, atau ai_off",
            )),
        }
    }

    pub async fn cancel_active_poll(&self) -> Value {
        self.bump_poll_epoch();
        let was_running = {
            let mut st = self.state.write().await;
            let prev = st.worker_status.running;
            st.worker_status.running = false;
            st.worker_status.phase = "cancelled".into();
            st.worker_status.active_tenant.clear();
            st.worker_status.phase_message = "AI Triage dibatalkan oleh analis.".into();
            self.save_state(&st).await;
            prev
        };
        self.emit_worker_event().await;
        self.emit_state_event().await;
        let snap = self.get_queue_snapshot(QueueFilters::default()).await;
        json!({
            "ok": true,
            "cancelled": true,
            "wasRunning": was_running,
            "snapshot": snap,
        })
    }

    pub async fn poll_once(self: &Arc<Self>, input: PollOnceInput) -> Result<Value, AppError> {
        let _guard = self.poll_lock.lock().await;
        let run_epoch = self.poll_epoch();
        let cfg = self.config.read().await.clone();
        if cfg.wazuh.url.trim().is_empty() {
            return Err(AppError::bad_request(
                "Wazuh Indexer URL belum dikonfigurasi.",
            ));
        }

        let explicit_from = input.from.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let explicit_to = input.to.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let explicit_range = input.range.as_deref().map(str::trim).filter(|s| !s.is_empty());

        let (window, inclusive_since, advance_watermark) = if let Some(from_raw) = explicit_from {
            let f_ms = parse_iso_ms(from_raw)
                .ok_or_else(|| AppError::bad_request("Parameter 'from' tidak valid."))?;
            let t_ms = if let Some(to_raw) = explicit_to {
                parse_iso_ms(to_raw)
                    .ok_or_else(|| AppError::bad_request("Parameter 'to' tidak valid."))?
            } else {
                now_ms()
            };
            (
                PollWindow {
                    since_iso: Some(format_ms_iso(f_ms)),
                    until_iso: Some(format_ms_iso(t_ms)),
                },
                true,
                false,
            )
        } else if let Some(range_raw) = explicit_range
            && let Some(span_ms) = poll_range_ms(range_raw)
        {
            let now_val = now_ms();
            (
                PollWindow {
                    since_iso: Some(format_ms_iso(now_val - span_ms)),
                    until_iso: Some(format_ms_iso(now_val)),
                },
                true,
                false,
            )
        } else {
            let wm = self.state.read().await.watermark_timestamp.clone();
            let (win, incl) =
                resolve_poll_window(wm.as_deref(), now_ms(), cfg.wazuh.poll_interval_min);
            (win, incl, true)
        };

        let page_size = input.size.unwrap_or(cfg.wazuh.default_fetch_size);
        self.execute_poll_window(&cfg, window, inclusive_since, page_size, advance_watermark, run_epoch)
            .await
    }

    pub async fn catch_up_gap(
        self: &Arc<Self>,
        input: CatchUpInput,
    ) -> Result<Value, AppError> {
        let enable_worker = input.enable_worker.unwrap_or(false);
        if enable_worker {
            {
                let mut cfg = self.config.write().await;
                cfg.worker_enabled = true;
                cfg.updated_at = Some(now_iso());
                self.save_config(&cfg).await?;
            }
            {
                let mut st = self.state.write().await;
                st.worker_paused_at = None;
                self.save_state(&st).await;
            }
            self.apply_scheduler().await;
        }

        let _guard = self.poll_lock.lock().await;
        let run_epoch = self.poll_epoch();
        let init_cfg = self.config.read().await.clone();
        if init_cfg.wazuh.url.trim().is_empty() {
            return Err(AppError::bad_request(
                "Wazuh Indexer URL belum dikonfigurasi.",
            ));
        }

        let max_pages = input.max_pages.unwrap_or(10).clamp(1, 20);
        let page_size = input.page_size.unwrap_or(init_cfg.wazuh.default_fetch_size);

        let fallback_since = {
            let st = self.state.read().await;
            st.worker_paused_at
                .clone()
                .or_else(|| st.worker_status.last_success_at.clone())
                .or_else(|| st.watermark_timestamp.clone())
                .unwrap_or_else(|| format_ms_iso(now_ms() - 60 * 60_000))
        };
        let initial_since_iso = if let Some(ref s) = input.since_iso
            && let Some(ms) = parse_iso_ms(s)
        {
            format_ms_iso(ms)
        } else {
            fallback_since
        };

        let mut cursor_since = initial_since_iso.clone();
        let mut total_fetched = 0usize;
        let mut total_excluded = 0usize;
        let mut total_analyzed = 0usize;
        let mut pages = 0usize;

        for page_idx in 0..max_pages {
            if run_epoch != self.poll_epoch() {
                let snap = self.get_queue_snapshot(QueueFilters::default()).await;
                return Ok(json!({
                    "ok": true,
                    "aborted": true,
                    "cancelled": true,
                    "pages": pages,
                    "fetchedCount": total_fetched,
                    "excludedCount": total_excluded,
                    "analyzedCount": total_analyzed,
                    "snapshot": snap,
                    "config": self.get_client_config().await,
                }));
            }

            let cfg = self.config.read().await.clone();
            let window = PollWindow {
                since_iso: Some(cursor_since.clone()),
                until_iso: Some(format_ms_iso(now_ms())),
            };
            let res = self
                .execute_poll_window(&cfg, window, page_idx == 0, page_size, true, run_epoch)
                .await?;

            if res.get("aborted").and_then(Value::as_bool).unwrap_or(false) {
                return Ok(res);
            }

            pages += 1;
            let pf = res.get("fetchedCount").and_then(Value::as_u64).unwrap_or(0) as usize;
            let pe = res.get("excludedCount").and_then(Value::as_u64).unwrap_or(0) as usize;
            let pa = res.get("analyzedCount").and_then(Value::as_u64).unwrap_or(0) as usize;
            total_fetched += pf;
            total_excluded += pe;
            total_analyzed += pa;

            if page_size == 0 || pf < page_size {
                break;
            }
            if let Some(wm) = self.state.read().await.watermark_timestamp.clone() {
                if wm == cursor_since {
                    break;
                }
                cursor_since = wm;
            } else {
                break;
            }
        }

        {
            let mut st = self.state.write().await;
            st.worker_paused_at = None;
            self.save_state(&st).await;
        }
        self.emit_worker_event().await;
        self.emit_state_event().await;

        let snap = self.get_queue_snapshot(QueueFilters::default()).await;
        Ok(json!({
            "ok": true,
            "sinceIso": initial_since_iso,
            "pages": pages,
            "fetchedCount": total_fetched,
            "excludedCount": total_excluded,
            "analyzedCount": total_analyzed,
            "snapshot": snap,
            "config": self.get_client_config().await,
        }))
    }

    async fn execute_poll_window(
        self: &Arc<Self>,
        cfg: &ServerConfig,
        window: PollWindow,
        inclusive_since: bool,
        page_size: usize,
        advance_watermark: bool,
        run_epoch: u64,
    ) -> Result<Value, AppError> {
        let started = now_ms();
        let started_iso = now_iso();
        {
            let mut st = self.state.write().await;
            st.worker_status.running = true;
            st.worker_status.phase = "fetching".into();
            st.worker_status.phase_message = "Menarik alert dari Wazuh Indexer...".into();
            st.worker_status.ai_active = cfg.ai_enabled;
            st.worker_status.ai_model = cfg.ollama.model.clone();
            st.worker_status.active_tenant.clear();
            st.worker_status.fetched_count = 0;
            st.worker_status.skipped_seen_count = 0;
            st.worker_status.excluded_count = 0;
            st.worker_status.candidate_count = 0;
            st.worker_status.analyzed_count = 0;
            st.worker_status.processed_chunks = 0;
            st.worker_status.total_chunks = 0;
            st.worker_status.last_poll_at = Some(started_iso);
            st.worker_status.last_error = None;
        }
        self.emit_worker_event().await;

        let (min_level, max_level) = severity_bounds(
            &cfg.wazuh.severity_preset,
            cfg.wazuh.min_rule_level,
            cfg.wazuh.max_rule_level,
        );

        let mut cancel_wazuh = self.poll_cancel_signal(run_epoch);
        let query_res = tokio::select! {
            biased;
            _ = cancel_wazuh.cancelled() => {
                let snap = self.get_queue_snapshot(QueueFilters::default()).await;
                return Ok(json!({
                    "ok": true,
                    "aborted": true,
                    "cancelled": true,
                    "fetchedCount": 0,
                    "excludedCount": 0,
                    "analyzedCount": 0,
                    "snapshot": snap,
                }));
            }
            res = query_wazuh_alerts(
                &cfg.wazuh,
                QueryWazuhParams {
                    since_iso: window.since_iso.clone(),
                    until_iso: window.until_iso.clone(),
                    inclusive_since,
                    size: page_size,
                    min_level,
                    max_level,
                    sort_order: "asc".into(),
                },
            ) => res,
        };

        let wazuh_res = match query_res {
            Ok(res) => res,
            Err(err) => {
                if run_epoch != self.poll_epoch() {
                    let snap = self.get_queue_snapshot(QueueFilters::default()).await;
                    return Ok(json!({
                        "ok": true,
                        "aborted": true,
                        "cancelled": true,
                        "fetchedCount": 0,
                        "excludedCount": 0,
                        "analyzedCount": 0,
                        "snapshot": snap,
                    }));
                }
                let mut st = self.state.write().await;
                st.worker_status.running = false;
                st.worker_status.phase = "error".into();
                st.worker_status.phase_message = err.message.clone();
                st.worker_status.last_error = Some(err.message.clone());
                st.worker_status.last_duration_ms = (now_ms() - started).max(0);
                self.save_state(&st).await;
                drop(st);
                self.emit_worker_event().await;
                self.emit_state_event().await;
                return Err(err);
            }
        };

        if run_epoch != self.poll_epoch() {
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            return Ok(json!({
                "ok": true,
                "aborted": true,
                "cancelled": true,
                "fetchedCount": 0,
                "excludedCount": 0,
                "analyzedCount": 0,
                "snapshot": snap,
            }));
        }

        let live_cfg = self.config.read().await.clone();
        let fetched_count = wazuh_res.hits.len();
        let (seen_ids, excluded_map_snap, existing_groups_snap, daily_baseline_snap, lane4_snap, dpkg_snap) = {
            let st = self.state.read().await;
            let seen = collect_seen_ids(
                &st.processed_alert_ids,
                &st.dismissed_alert_ids,
                &st.case_created_alert_ids,
                &st.groups,
            );
            (
                seen,
                st.excluded_alert_map.clone(),
                st.groups.clone(),
                st.rule_agent_daily_counts.clone(),
                st.lane4_ip_seen_24h.clone(),
                st.host_dpkg_hourly.clone(),
            )
        };

        let (skipped_seen_count, excluded_count, by_tenant_buckets, newly_excluded, mut lane_out_opt) =
            if live_cfg.lane_routing.enabled {
                let l_out = route_and_aggregate_lanes(
                    &wazuh_res.hits,
                    LaneRouteOptions {
                        skip_seen: true,
                        tenant_filter: "",
                        seen_ids: Some(seen_ids),
                        excluded_ids: Some(&excluded_map_snap),
                        tenant_mapping: &live_cfg.wazuh.tenant_mapping,
                        known_tenants: &live_cfg.known_tenants,
                        exclusion_rules: &live_cfg.exclusion_rules,
                        lane_cfg: &live_cfg.lane_routing,
                        existing_lane4_ips: &lane4_snap,
                        existing_host_dpkg: &dpkg_snap,
                        now_ms_val: now_ms(),
                    },
                );
                (
                    l_out.already_seen_count,
                    l_out.excluded_count,
                    l_out.by_tenant_buckets.clone(),
                    l_out.newly_excluded.clone(),
                    Some(l_out),
                )
            } else {
                let pre = pre_group_by_tenant(
                    &wazuh_res.hits,
                    PreGroupOptions {
                        skip_seen: true,
                        mutate_exclusions: true,
                        tenant_filter: "",
                        seen_ids: Some(seen_ids),
                        excluded_ids: Some(&excluded_map_snap),
                        tenant_mapping: &live_cfg.wazuh.tenant_mapping,
                        known_tenants: &live_cfg.known_tenants,
                        exclusion_rules: &live_cfg.exclusion_rules,
                    },
                );
                (
                    pre.already_seen_count,
                    pre.excluded_count,
                    pre.by_tenant_buckets,
                    pre.newly_excluded,
                    None,
                )
            };

        let candidate_count: usize = by_tenant_buckets
            .values()
            .flat_map(|m| m.values())
            .map(|c| c.alerts.len())
            .sum();
        let (div_a_cnt, div_b_cnt, l1_cnt, l2_cnt, l3_cnt, l4_cnt, l_grp_cnt) =
            if let Some(ref l_out) = lane_out_opt {
                let da: usize = l_out.diverted_vuln.iter().map(|e| e.alert_count).sum();
                let db: usize = l_out.diverted_health.iter().map(|e| e.alert_count).sum();
                let mut c1 = 0usize;
                let mut c2 = 0usize;
                let mut c3 = 0usize;
                let mut c4 = 0usize;
                let mut gc = 0usize;
                for tmap in by_tenant_buckets.values() {
                    for cand in tmap.values() {
                        gc += 1;
                        let n = cand.alerts.len();
                        match cand.lane.as_deref() {
                            Some("lane_1") => c1 += n,
                            Some("lane_2") => c2 += n,
                            Some("lane_3") => c3 += n,
                            Some("lane_4") => c4 += n,
                            _ => {}
                        }
                    }
                }
                (da, db, c1, c2, c3, c4, gc)
            } else {
                (0, 0, 0, 0, 0, 0, 0)
            };

        {
            let mut st = self.state.write().await;
            st.worker_status.fetched_count = fetched_count;
            st.worker_status.skipped_seen_count = skipped_seen_count;
            st.worker_status.excluded_count = excluded_count;
            st.worker_status.candidate_count = candidate_count;
            st.worker_status.diverted_a_count = div_a_cnt;
            st.worker_status.diverted_b_count = div_b_cnt;
            st.worker_status.lane_1_count = l1_cnt;
            st.worker_status.lane_2_count = l2_cnt;
            st.worker_status.lane_3_count = l3_cnt;
            st.worker_status.lane_4_count = l4_cnt;
            st.worker_status.lane_groups_count = l_grp_cnt;
            st.worker_status.ai_active = live_cfg.ai_enabled;
            st.worker_status.ai_model = live_cfg.ollama.model.clone();
            st.worker_status.phase = if candidate_count > 0 {
                if live_cfg.ai_enabled {
                    "analyzing".into()
                } else {
                    "queuing".into()
                }
            } else {
                "idle".into()
            };
            st.worker_status.phase_message = if candidate_count == 0 {
                if div_a_cnt > 0 || div_b_cnt > 0 {
                    format!(
                        "Selesai menarik {fetched_count} alert ({excluded_count} excluded, {div_a_cnt} dialihkan A, {div_b_cnt} dialihkan B, 0 kandidat AI)."
                    )
                } else {
                    format!(
                        "Selesai menarik {fetched_count} alert ({excluded_count} excluded, 0 kandidat baru)."
                    )
                }
            } else if l_grp_cnt > 0 {
                format!("{candidate_count} alert diagregasi ke {l_grp_cnt} kelompok jalur.")
            } else {
                format!("{candidate_count} alert kandidat siap diproses.")
            };
        }
        self.emit_worker_event().await;

        let cand_days_opt = lane_out_opt.as_ref().map(|l| &l.candidate_days);
        let engine_ref = Arc::clone(self);
        let ai_out = run_ai_on_tenant_buckets(
            TenantAiRunInput {
                ollama: &self.ollama,
                ip_intel_client: &self.ip_intel,
                misp_client: &self.misp,
                config_lock: &self.config,
                force_ai: false,
                by_tenant_buckets: &by_tenant_buckets,
                existing_groups: &existing_groups_snap,
                daily_baseline: Some(&daily_baseline_snap),
                candidate_days: cand_days_opt,
                cancel: Some(self.poll_cancel_signal(run_epoch)),
            },
            move |prog| {
                let engine = Arc::clone(&engine_ref);
                async move {
                    if run_epoch != engine.poll_epoch() {
                        return;
                    }
                    let ai_active_now = engine.config.read().await.ai_enabled;
                    {
                        let mut st = engine.state.write().await;
                        st.worker_status.active_tenant = prog.active_tenant;
                        st.worker_status.ai_active = ai_active_now;
                        st.worker_status.ai_model = prog.active_model;
                        st.worker_status.processed_chunks = prog.processed_chunks;
                        st.worker_status.total_chunks = prog.total_chunks;
                        st.worker_status.analyzed_count = prog.analyzed_count;
                        st.worker_status.phase_message = prog.phase_message;
                    }
                    engine.emit_worker_event().await;
                }
            },
        )
        .await;

        if ai_out.cancelled || run_epoch != self.poll_epoch() {
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            return Ok(json!({
                "ok": true,
                "aborted": true,
                "cancelled": true,
                "fetchedCount": 0,
                "excludedCount": 0,
                "analyzedCount": 0,
                "snapshot": snap,
            }));
        }

        let newest_ts = extract_newest_timestamp(&wazuh_res.hits);

        {
            let mut st = self.state.write().await;
            if !ai_out.groups.is_empty() {
                append_semantic_groups_to_list(&mut st.groups, ai_out.groups);
                if st.groups.len() > MAX_ACTIVE_GROUPS {
                    st.groups.truncate(MAX_ACTIVE_GROUPS);
                }
            }

            let mut existing_proc: HashSet<String> =
                st.processed_alert_ids.iter().cloned().collect();
            for h in &wazuh_res.hits {
                if existing_proc.insert(h.alert_id.clone()) {
                    st.processed_alert_ids.push(h.alert_id.clone());
                }
            }
            for (aid, entry) in newly_excluded {
                st.excluded_alert_map.insert(aid, entry);
            }
            for aid in &ai_out.dropped_alert_ids {
                if existing_proc.insert(aid.clone()) {
                    st.processed_alert_ids.push(aid.clone());
                }
            }
            merge_pre_dropped_entries(&mut st.pre_dropped_summary, ai_out.pre_dropped_entries);
            merge_embedding_dedup_entries(
                &mut st.embedding_dedup_summary,
                ai_out.embedding_dedup_entries,
            );
            if let Some(l_out) = lane_out_opt.take() {
                let now_cut = now_ms();
                merge_diverted_entries(&mut st.diverted_vuln_groups, l_out.diverted_vuln);
                merge_diverted_entries(&mut st.diverted_agent_health_groups, l_out.diverted_health);
                merge_lane4_seen_24h(&mut st.lane4_ip_seen_24h, l_out.batch_lane4_ips, now_cut);
                merge_host_dpkg_hourly(&mut st.host_dpkg_hourly, l_out.batch_dpkg_by_hour);
                merge_lane_daily_stats(
                    &mut st.lane_daily_stats,
                    &l_out.daily_alerts_by_lane,
                    &l_out.daily_groups_by_lane,
                    &l_out.daily_noise_filtered,
                    &ai_out.auto_passed_by_day,
                    &ai_out.llm_evaluated_by_day,
                );
            }
            record_daily_counts(
                &mut st.rule_agent_daily_counts,
                &by_tenant_buckets,
                &current_utc_day_key(),
            );
            trim_seen_ids(&mut st.processed_alert_ids, MAX_SEEN_IDS);

            if advance_watermark {
                if let Some(ref nt) = newest_ts {
                    st.watermark_timestamp = Some(nt.clone());
                } else if st.watermark_timestamp.is_none()
                    && let Some(ref u) = window.until_iso
                {
                    st.watermark_timestamp = Some(u.clone());
                }
            }

            let (final_ai_active, final_ai_model) = {
                let live = self.config.read().await;
                (live.ai_enabled, live.ollama.model.clone())
            };
            let dur = (now_ms() - started).max(0);
            st.worker_status.running = false;
            st.worker_status.phase = "idle".into();
            st.worker_status.ai_active = final_ai_active;
            st.worker_status.ai_model = final_ai_model;
            if !final_ai_active {
                st.worker_status.processed_chunks = 0;
                st.worker_status.total_chunks = 0;
            }
            st.worker_status.skipped_seen_count = skipped_seen_count;
            if let Some(ref cb_err) = ai_out.circuit_breaker_error {
                let cb_msg = format!(
                    "Ollama/GPU tidak merespons ({cb_err}) — sisa grup diamankan sebagai Unanalyzed."
                );
                st.worker_status.last_error = Some(cb_msg.clone());
                st.worker_status.phase_message = cb_msg;
            } else {
                st.worker_status.last_error = None;
                st.worker_status.phase_message =
                    if div_a_cnt > 0 || div_b_cnt > 0 || l_grp_cnt > 0 {
                        format!(
                            "Poll selesai: {fetched_count} alert ({l_grp_cnt} grup jalur), {excluded_count} excluded, {div_a_cnt} dialihkan A, {div_b_cnt} dialihkan B, {} lolos otomatis, {} AI.",
                            ai_out.pre_direct_count, ai_out.analyzed_count
                        )
                    } else if ai_out.pre_direct_count > 0 || ai_out.pre_dropped_count > 0 {
                        format!(
                            "Poll selesai: {fetched_count} alert, {excluded_count} excluded, {} bypass, {} AI, {} pre-skip.",
                            ai_out.pre_direct_count,
                            ai_out.analyzed_count,
                            ai_out.pre_dropped_count
                        )
                    } else {
                        format!(
                            "Poll selesai: {fetched_count} alert, {excluded_count} excluded, {} dianalisis AI.",
                            ai_out.analyzed_count
                        )
                    };
            }
            st.worker_status.active_tenant.clear();
            st.worker_status.last_duration_ms = dur;
            st.worker_status.last_success_at = Some(now_iso());
            st.worker_status.last_batch_count = fetched_count;
            st.worker_status.last_excluded_count = excluded_count;
            st.worker_status.last_analyzed_count = ai_out.analyzed_count;
            st.worker_status.pre_direct_count = ai_out.pre_direct_count;
            st.worker_status.pre_dropped_count = ai_out.pre_dropped_count;
            st.worker_status.embedding_dedup_saved = ai_out.embedding_dedup_saved;
            st.worker_status.analyzed_count = ai_out.analyzed_count;
            self.save_state(&st).await;
        }

        self.emit_worker_event().await;
        self.emit_state_event().await;

        let snap = self.get_queue_snapshot(QueueFilters::default()).await;
        Ok(json!({
            "ok": true,
            "fetchedCount": fetched_count,
            "excludedCount": excluded_count,
            "analyzedCount": ai_out.analyzed_count,
            "preDirectCount": ai_out.pre_direct_count,
            "preDroppedCount": ai_out.pre_dropped_count,
            "embeddingDedupSaved": ai_out.embedding_dedup_saved,
            "window": {
                "sinceIso": window.since_iso,
                "untilIso": window.until_iso,
            },
            "snapshot": snap,
        }))
    }

    pub async fn reanalyze_unanalyzed(
        self: &Arc<Self>,
        input: ReanalyzeInput,
    ) -> Result<Value, AppError> {
        let is_batch = input.source.as_deref() == Some("batch24h");
        if input.enable_ai.unwrap_or(false) && !self.config.read().await.ai_enabled {
            {
                let mut cfg = self.config.write().await;
                cfg.ai_enabled = true;
                cfg.updated_at = Some(now_iso());
                self.save_config(&cfg).await?;
            }
            self.state.write().await.worker_status.ai_active = true;
            self.emit_worker_event().await;
        }

        let cfg = self.config.read().await.clone();
        if !cfg.ai_enabled {
            return Err(AppError::bad_request(
                "AI Ollama masih OFF. Aktifkan AI terlebih dahulu untuk analisis ulang.",
            ));
        }

        let _guard = self.poll_lock.lock().await;
        let run_epoch = self.poll_epoch();
        let filter_ids: HashSet<String> = input
            .group_ids
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();

        let (target_groups, analyzed_existing) = if is_batch {
            let b = self.batch24h.read().await;
            let mut un = Vec::new();
            let mut rest = Vec::new();
            for g in &b.groups {
                if g.unanalyzed && (filter_ids.is_empty() || filter_ids.contains(&g.group_id)) {
                    un.push(g.clone());
                } else {
                    rest.push(g.clone());
                }
            }
            (un, rest)
        } else {
            let st = self.state.read().await;
            let mut un = Vec::new();
            let mut rest = Vec::new();
            for g in &st.groups {
                if g.unanalyzed && (filter_ids.is_empty() || filter_ids.contains(&g.group_id)) {
                    un.push(g.clone());
                } else {
                    rest.push(g.clone());
                }
            }
            (un, rest)
        };

        if target_groups.is_empty() {
            let snap_val = if is_batch {
                serde_json::to_value(self.get_batch24h_snapshot(QueueFilters::default()).await)
                    .unwrap_or(Value::Null)
            } else {
                serde_json::to_value(self.get_queue_snapshot(QueueFilters::default()).await)
                    .unwrap_or(Value::Null)
            };
            return Ok(json!({
                "ok": true,
                "reanalyzedGroups": 0,
                "analyzedAlerts": 0,
                "snapshot": snap_val,
                "config": self.get_client_config().await,
            }));
        }

        let mut all_alerts = Vec::new();
        for g in &target_groups {
            all_alerts.extend(g.alerts.clone());
        }

        let started = now_ms();
        {
            let mut st = self.state.write().await;
            st.worker_status.running = true;
            st.worker_status.phase = "analyzing".into();
            st.worker_status.phase_message = format!(
                "Menganalisis ulang {} grup unanalyzed...",
                target_groups.len()
            );
            st.worker_status.processed_chunks = 0;
            st.worker_status.total_chunks = 0;
        }
        self.emit_worker_event().await;

        let (re_buckets, re_days) = if cfg.lane_routing.enabled {
            let (l4_snap, dpkg_snap) = {
                let st = self.state.read().await;
                (st.lane4_ip_seen_24h.clone(), st.host_dpkg_hourly.clone())
            };
            let l_out = route_and_aggregate_lanes(
                &all_alerts,
                LaneRouteOptions {
                    skip_seen: false,
                    tenant_filter: "",
                    seen_ids: None,
                    excluded_ids: None,
                    tenant_mapping: &cfg.wazuh.tenant_mapping,
                    known_tenants: &cfg.known_tenants,
                    exclusion_rules: &cfg.exclusion_rules,
                    lane_cfg: &cfg.lane_routing,
                    existing_lane4_ips: &l4_snap,
                    existing_host_dpkg: &dpkg_snap,
                    now_ms_val: now_ms(),
                },
            );
            (l_out.by_tenant_buckets, Some(l_out.candidate_days))
        } else {
            let pre = pre_group_by_tenant(
                &all_alerts,
                PreGroupOptions {
                    skip_seen: false,
                    mutate_exclusions: false,
                    tenant_filter: "",
                    seen_ids: None,
                    excluded_ids: None,
                    tenant_mapping: &cfg.wazuh.tenant_mapping,
                    known_tenants: &cfg.known_tenants,
                    exclusion_rules: &cfg.exclusion_rules,
                },
            );
            (pre.by_tenant_buckets, None)
        };

        let engine_ref = Arc::clone(self);
        let ai_out = run_ai_on_tenant_buckets(
            TenantAiRunInput {
                ollama: &self.ollama,
                ip_intel_client: &self.ip_intel,
                misp_client: &self.misp,
                config_lock: &self.config,
                force_ai: true,
                by_tenant_buckets: &re_buckets,
                existing_groups: &analyzed_existing,
                daily_baseline: None,
                candidate_days: re_days.as_ref(),
                cancel: Some(self.poll_cancel_signal(run_epoch)),
            },
            move |prog| {
                let engine = Arc::clone(&engine_ref);
                async move {
                    if run_epoch != engine.poll_epoch() {
                        return;
                    }
                    let ai_active_now = engine.config.read().await.ai_enabled;
                    {
                        let mut st = engine.state.write().await;
                        st.worker_status.active_tenant = prog.active_tenant;
                        st.worker_status.ai_active = ai_active_now;
                        st.worker_status.ai_model = prog.active_model;
                        st.worker_status.processed_chunks = prog.processed_chunks;
                        st.worker_status.total_chunks = prog.total_chunks;
                        st.worker_status.analyzed_count = prog.analyzed_count;
                        st.worker_status.phase_message = prog.phase_message;
                    }
                    engine.emit_worker_event().await;
                }
            },
        )
        .await;

        if ai_out.cancelled || run_epoch != self.poll_epoch() {
            let snap_val = if is_batch {
                serde_json::to_value(self.get_batch24h_snapshot(QueueFilters::default()).await)
                    .unwrap_or(Value::Null)
            } else {
                serde_json::to_value(self.get_queue_snapshot(QueueFilters::default()).await)
                    .unwrap_or(Value::Null)
            };
            return Ok(json!({
                "ok": true,
                "aborted": true,
                "cancelled": true,
                "reanalyzedGroups": 0,
                "analyzedAlerts": 0,
                "snapshot": snap_val,
                "config": self.get_client_config().await,
            }));
        }

        let target_ids: HashSet<String> =
            target_groups.iter().map(|g| g.group_id.clone()).collect();
        let reanalyzed_groups = target_groups.len();
        let analyzed_alerts = ai_out.analyzed_count;
        let (final_ai_active, final_ai_model) = {
            let live = self.config.read().await;
            (live.ai_enabled, live.ollama.model.clone())
        };

        if is_batch {
            {
                let mut b = self.batch24h.write().await;
                b.groups.retain(|g| !target_ids.contains(&g.group_id));
                append_semantic_groups_to_list(&mut b.groups, ai_out.groups);
                self.save_batch24h(&b).await;
            }
            {
                let mut st = self.state.write().await;
                st.worker_status.running = false;
                st.worker_status.phase = "idle".into();
                st.worker_status.ai_active = final_ai_active;
                st.worker_status.ai_model = final_ai_model;
                st.worker_status.active_tenant.clear();
                st.worker_status.last_duration_ms = (now_ms() - started).max(0);
                if let Some(ref cb_err) = ai_out.circuit_breaker_error {
                    let cb_msg = format!(
                        "Ollama/GPU tidak merespons ({cb_err}) — sisa grup diamankan sebagai Unanalyzed."
                    );
                    st.worker_status.last_error = Some(cb_msg.clone());
                    st.worker_status.phase_message = cb_msg;
                } else {
                    st.worker_status.last_error = None;
                }
            }
            self.emit_worker_event().await;
            self.emit_batch24h_event().await;
            let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "reanalyzedGroups": reanalyzed_groups,
                "analyzedAlerts": analyzed_alerts,
                "snapshot": snap,
                "config": self.get_client_config().await,
            }))
        } else {
            {
                let mut st = self.state.write().await;
                st.groups.retain(|g| !target_ids.contains(&g.group_id));
                append_semantic_groups_to_list(&mut st.groups, ai_out.groups);
                merge_pre_dropped_entries(&mut st.pre_dropped_summary, ai_out.pre_dropped_entries);
                merge_embedding_dedup_entries(
                    &mut st.embedding_dedup_summary,
                    ai_out.embedding_dedup_entries,
                );
                st.worker_status.running = false;
                st.worker_status.phase = "idle".into();
                st.worker_status.ai_active = final_ai_active;
                st.worker_status.ai_model = final_ai_model;
                st.worker_status.active_tenant.clear();
                st.worker_status.last_duration_ms = (now_ms() - started).max(0);
                st.worker_status.last_analyzed_count = analyzed_alerts;
                st.worker_status.pre_direct_count = ai_out.pre_direct_count;
                st.worker_status.pre_dropped_count = ai_out.pre_dropped_count;
                st.worker_status.embedding_dedup_saved = ai_out.embedding_dedup_saved;
                if let Some(ref cb_err) = ai_out.circuit_breaker_error {
                    let cb_msg = format!(
                        "Ollama/GPU tidak merespons ({cb_err}) — sisa grup diamankan sebagai Unanalyzed."
                    );
                    st.worker_status.last_error = Some(cb_msg.clone());
                    st.worker_status.phase_message = cb_msg;
                } else {
                    st.worker_status.last_error = None;
                    st.worker_status.phase_message = format!(
                        "Analisis ulang selesai: {analyzed_alerts} alert berhasil dianalisis."
                    );
                }
                self.save_state(&st).await;
            }
            self.emit_worker_event().await;
            self.emit_state_event().await;
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "reanalyzedGroups": reanalyzed_groups,
                "analyzedAlerts": analyzed_alerts,
                "snapshot": snap,
                "config": self.get_client_config().await,
            }))
        }
    }

    pub async fn start_batch24h_pull(
        self: &Arc<Self>,
        input: Batch24hRunInput,
    ) -> Result<Value, AppError> {
        let cfg = self.config.read().await.clone();
        if cfg.wazuh.url.trim().is_empty() {
            return Err(AppError::bad_request(
                "Wazuh Indexer URL belum dikonfigurasi.",
            ));
        }

        let range_str = input
            .range
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("24h")
            .to_owned();
        let from_str = input
            .from
            .as_deref()
            .or(input.since.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let to_str = input
            .to
            .as_deref()
            .or(input.until.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let now_val = now_ms();
        let window = if let Some(f_raw) = from_str {
            let f_ms = parse_iso_ms(f_raw)
                .ok_or_else(|| AppError::bad_request("Parameter waktu 'from' tidak valid."))?;
            let t_ms = if let Some(t_raw) = to_str {
                parse_iso_ms(t_raw)
                    .ok_or_else(|| AppError::bad_request("Parameter waktu 'to' tidak valid."))?
            } else {
                now_val
            };
            PollWindow {
                since_iso: Some(format_ms_iso(f_ms)),
                until_iso: Some(format_ms_iso(t_ms)),
            }
        } else {
            let span_ms = poll_range_ms(&range_str).ok_or_else(|| {
                AppError::bad_request(format!(
                    "Rentang batch tidak dikenal: {range_str}."
                ))
            })?;
            PollWindow {
                since_iso: Some(format_ms_iso(now_val - span_ms)),
                until_iso: Some(format_ms_iso(now_val)),
            }
        };

        let max_size = input.size.unwrap_or(cfg.wazuh.default_fetch_size);
        let tenant_filter = input
            .tenant_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let run_epoch = {
            let mut b = self.batch24h.write().await;
            if b.job.running {
                return Err(AppError::conflict(
                    "Penarikan 24 Jam sedang berjalan. Tunggu selesai atau klik Batalkan.",
                ));
            }
            let next_ep = self.bump_batch24h_epoch();
            b.groups.clear();
            b.job = Batch24hJob {
                running: true,
                phase: "fetching".into(),
                percent: 5,
                message: "Menarik alert dari Wazuh Indexer…".into(),
                range: range_str,
                since_iso: window.since_iso.clone(),
                until_iso: window.until_iso.clone(),
                fetched_count: 0,
                excluded_count: 0,
                total_candidates: 0,
                processed_chunks: 0,
                total_chunks: 0,
                current_tenant: tenant_filter.clone(),
                started_at: Some(now_iso()),
                finished_at: None,
                error: None,
            };
            self.save_batch24h(&b).await;
            next_ep
        };

        self.emit_batch24h_event().await;
        let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;

        let engine = Arc::clone(self);
        tokio::spawn(async move {
            engine
                .run_batch24h_worker(window, max_size, tenant_filter, run_epoch)
                .await;
        });

        Ok(json!({
            "ok": true,
            "started": true,
            "snapshot": snap,
        }))
    }

    async fn run_batch24h_worker(
        self: &Arc<Self>,
        window: PollWindow,
        max_size: usize,
        tenant_filter: Option<String>,
        run_epoch: u64,
    ) {
        let _guard = self.batch24h_lock.lock().await;
        if run_epoch != self.batch24h_epoch() {
            return;
        }
        let cfg = self.config.read().await.clone();
        let (min_level, max_level) = severity_bounds(
            &cfg.wazuh.severity_preset,
            cfg.wazuh.min_rule_level,
            cfg.wazuh.max_rule_level,
        );

        let mut cancel_wazuh = self.batch24h_cancel_signal(run_epoch);
        let query_res = tokio::select! {
            biased;
            _ = cancel_wazuh.cancelled() => return,
            res = query_wazuh_alerts(
                &cfg.wazuh,
                QueryWazuhParams {
                    since_iso: window.since_iso.clone(),
                    until_iso: window.until_iso.clone(),
                    inclusive_since: true,
                    size: max_size,
                    min_level,
                    max_level,
                    sort_order: "desc".into(),
                },
            ) => res,
        };

        let wazuh_res = match query_res {
            Ok(res) => res,
            Err(err) => {
                if run_epoch != self.batch24h_epoch() {
                    return;
                }
                let mut b = self.batch24h.write().await;
                b.job.running = false;
                b.job.phase = "error".into();
                b.job.error = Some(err.message.clone());
                b.job.current_tenant = None;
                b.job.finished_at = Some(now_iso());
                b.job.message = format!("Gagal: {}", err.message);
                self.save_batch24h(&b).await;
                drop(b);
                self.emit_batch24h_event().await;
                return;
            }
        };

        if run_epoch != self.batch24h_epoch() {
            return;
        }

        let live_cfg = self.config.read().await.clone();
        let fetched_count = wazuh_res.hits.len();
        let (b24_excluded, b24_buckets, b24_days) = if live_cfg.lane_routing.enabled {
            let (l4_snap, dpkg_snap) = {
                let st = self.state.read().await;
                (st.lane4_ip_seen_24h.clone(), st.host_dpkg_hourly.clone())
            };
            let l_out = route_and_aggregate_lanes(
                &wazuh_res.hits,
                LaneRouteOptions {
                    skip_seen: false,
                    tenant_filter: tenant_filter.as_deref().unwrap_or(""),
                    seen_ids: None,
                    excluded_ids: None,
                    tenant_mapping: &live_cfg.wazuh.tenant_mapping,
                    known_tenants: &live_cfg.known_tenants,
                    exclusion_rules: &live_cfg.exclusion_rules,
                    lane_cfg: &live_cfg.lane_routing,
                    existing_lane4_ips: &l4_snap,
                    existing_host_dpkg: &dpkg_snap,
                    now_ms_val: now_ms(),
                },
            );
            (
                l_out.excluded_count,
                l_out.by_tenant_buckets,
                Some(l_out.candidate_days),
            )
        } else {
            let pre = pre_group_by_tenant(
                &wazuh_res.hits,
                PreGroupOptions {
                    skip_seen: false,
                    mutate_exclusions: false,
                    tenant_filter: tenant_filter.as_deref().unwrap_or(""),
                    seen_ids: None,
                    excluded_ids: None,
                    tenant_mapping: &live_cfg.wazuh.tenant_mapping,
                    known_tenants: &live_cfg.known_tenants,
                    exclusion_rules: &live_cfg.exclusion_rules,
                },
            );
            (pre.excluded_count, pre.by_tenant_buckets, None)
        };
        let total_candidates: usize = b24_buckets
            .values()
            .flat_map(|m| m.values())
            .map(|c| c.alerts.len())
            .sum();

        {
            let mut b = self.batch24h.write().await;
            b.job.fetched_count = fetched_count;
            b.job.excluded_count = b24_excluded;
            b.job.total_candidates = total_candidates;
            b.job.phase = if total_candidates > 0 {
                if live_cfg.ai_enabled {
                    "analyzing".into()
                } else {
                    "queuing".into()
                }
            } else {
                "done".into()
            };
            b.job.percent = if total_candidates > 0 { 25 } else { 100 };
            b.job.message = if total_candidates == 0 {
                format!(
                    "Selesai · 0 grup dari {fetched_count} alert (Excluded: {b24_excluded})"
                )
            } else {
                format!("Menganalisis {total_candidates} alert kandidat...")
            };
        }
        self.emit_batch24h_event().await;

        if total_candidates == 0 {
            let mut b = self.batch24h.write().await;
            b.groups.clear();
            b.job.running = false;
            b.job.phase = "done".into();
            b.job.percent = 100;
            b.job.current_tenant = None;
            b.job.finished_at = Some(now_iso());
            self.save_batch24h(&b).await;
            drop(b);
            self.emit_batch24h_event().await;
            return;
        }

        let engine_ref = Arc::clone(self);
        let ai_out = run_ai_on_tenant_buckets(
            TenantAiRunInput {
                ollama: &self.ollama,
                ip_intel_client: &self.ip_intel,
                misp_client: &self.misp,
                config_lock: &self.config,
                force_ai: false,
                by_tenant_buckets: &b24_buckets,
                existing_groups: &[],
                daily_baseline: None,
                candidate_days: b24_days.as_ref(),
                cancel: Some(self.batch24h_cancel_signal(run_epoch)),
            },
            move |prog| {
                let engine = Arc::clone(&engine_ref);
                async move {
                    if run_epoch != engine.batch24h_epoch() {
                        return;
                    }
                    {
                        let mut b = engine.batch24h.write().await;
                        b.job.current_tenant = Some(prog.active_tenant.clone());
                        b.job.processed_chunks = prog.processed_chunks;
                        b.job.total_chunks = prog.total_chunks;
                        let ratio = (prog.processed_chunks * 70)
                            .checked_div(prog.total_chunks)
                            .unwrap_or(70);
                        b.job.percent = (25 + ratio as u32).min(95);
                        b.job.message = prog.phase_message;
                    }
                    engine.emit_batch24h_event().await;
                }
            },
        )
        .await;

        if ai_out.cancelled || run_epoch != self.batch24h_epoch() {
            return;
        }

        let live_ai_enabled = self.config.read().await.ai_enabled;
        {
            let mut b = self.batch24h.write().await;
            let mut list = Vec::new();
            append_semantic_groups_to_list(&mut list, ai_out.groups);
            b.groups = list;
            let groups_len = b.groups.len();
            b.job.running = false;
            b.job.phase = "done".into();
            b.job.percent = 100;
            b.job.current_tenant = None;
            b.job.finished_at = Some(now_iso());
            if let Some(ref cb_err) = ai_out.circuit_breaker_error {
                let cb_msg = format!(
                    "Ollama/GPU tidak merespons ({cb_err}) — sisa grup diamankan sebagai Unanalyzed."
                );
                b.job.error = Some(cb_msg.clone());
                b.job.message = format!(
                    "Selesai parsial · {groups_len} grup dari {fetched_count} alert (Ollama/GPU berhenti: {cb_err})"
                );
            } else {
                b.job.error = None;
                b.job.message = if live_ai_enabled {
                    format!(
                        "Selesai · {groups_len} grup dari {fetched_count} alert (Excluded: {b24_excluded})"
                    )
                } else {
                    format!(
                        "Selesai · {groups_len} grup dari {fetched_count} alert (Excluded: {b24_excluded} · AI OFF)"
                    )
                };
            }
            self.save_batch24h(&b).await;
        }
        self.emit_batch24h_event().await;
    }

    pub async fn cancel_batch24h_pull(&self) -> Value {
        self.bump_batch24h_epoch();
        {
            let mut b = self.batch24h.write().await;
            b.job.running = false;
            b.job.phase = "cancelled".into();
            b.job.current_tenant = None;
            b.job.finished_at = Some(now_iso());
            b.job.message = "Penarikan dibatalkan oleh analis".into();
            self.save_batch24h(&b).await;
        }
        self.emit_batch24h_event().await;
        let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
        json!({ "ok": true, "snapshot": snap })
    }

    pub async fn clear_batch24h(&self) -> Value {
        self.bump_batch24h_epoch();
        let cleared_groups = {
            let mut b = self.batch24h.write().await;
            let cnt = b.groups.len();
            *b = Batch24hState::default();
            self.save_batch24h(&b).await;
            cnt
        };
        self.emit_batch24h_event().await;
        let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
        json!({
            "ok": true,
            "clearedGroups": cleared_groups,
            "snapshot": snap,
        })
    }

    pub async fn merge_groups(&self, is_queue: bool, group_ids: &[String]) -> Result<Value, AppError> {
        let merged = if is_queue {
            let mut st = self.state.write().await;
            let (next_list, merged) = merge_groups_in_list(&st.groups, group_ids)?;
            st.groups = next_list;
            self.save_state(&st).await;
            merged
        } else {
            let mut b = self.batch24h.write().await;
            let (next_list, merged) = merge_groups_in_list(&b.groups, group_ids)?;
            b.groups = next_list;
            self.save_batch24h(&b).await;
            merged
        };

        if is_queue {
            self.emit_state_event().await;
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            Ok(json!({ "ok": true, "group": merged, "snapshot": snap }))
        } else {
            self.emit_batch24h_event().await;
            let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
            Ok(json!({ "ok": true, "group": merged, "snapshot": snap }))
        }
    }

    pub async fn remove_alerts_from_group(
        &self,
        is_queue: bool,
        group_id: &str,
        alert_ids: &[String],
    ) -> Result<Value, AppError> {
        let outcome = if is_queue {
            let mut st = self.state.write().await;
            let res = remove_alerts_from_group_in_list(&st.groups, group_id, alert_ids)?;
            st.groups = res.next_list.clone();
            let mut seen_dismissed: HashSet<String> =
                st.dismissed_alert_ids.iter().cloned().collect();
            for al in &res.removed {
                if seen_dismissed.insert(al.alert_id.clone()) {
                    st.dismissed_alert_ids.push(al.alert_id.clone());
                }
            }
            trim_seen_ids(&mut st.dismissed_alert_ids, MAX_SEEN_IDS);
            self.save_state(&st).await;
            res
        } else {
            let mut b = self.batch24h.write().await;
            let res = remove_alerts_from_group_in_list(&b.groups, group_id, alert_ids)?;
            b.groups = res.next_list.clone();
            self.save_batch24h(&b).await;
            res
        };

        if is_queue {
            self.emit_state_event().await;
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "removedCount": outcome.removed.len(),
                "groupRemoved": outcome.group_removed,
                "group": outcome.group,
                "snapshot": snap,
            }))
        } else {
            self.emit_batch24h_event().await;
            let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "removedCount": outcome.removed.len(),
                "groupRemoved": outcome.group_removed,
                "group": outcome.group,
                "snapshot": snap,
            }))
        }
    }

    pub async fn split_group_alerts(
        &self,
        is_queue: bool,
        group_id: &str,
        alert_ids: &[String],
        incident_title: &str,
        verdict: &str,
    ) -> Result<Value, AppError> {
        let res = if is_queue {
            let mut st = self.state.write().await;
            let out = split_group_alerts_in_list(
                &st.groups,
                group_id,
                alert_ids,
                incident_title,
                verdict,
            )?;
            st.groups = out.next_list.clone();
            self.save_state(&st).await;
            out
        } else {
            let mut b = self.batch24h.write().await;
            let out = split_group_alerts_in_list(
                &b.groups,
                group_id,
                alert_ids,
                incident_title,
                verdict,
            )?;
            b.groups = out.next_list.clone();
            self.save_batch24h(&b).await;
            out
        };

        if is_queue {
            self.emit_state_event().await;
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "sourceGroup": res.source_group,
                "newGroup": res.new_group,
                "snapshot": snap,
            }))
        } else {
            self.emit_batch24h_event().await;
            let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "sourceGroup": res.source_group,
                "newGroup": res.new_group,
                "snapshot": snap,
            }))
        }
    }

    pub async fn dismiss_groups(
        &self,
        is_queue: bool,
        group_ids: &[String],
        verdict: &str,
    ) -> Result<Value, AppError> {
        let dismissed_groups = if is_queue {
            let mut st = self.state.write().await;
            let (to_remove, remaining) = dismiss_groups_in_list(&st.groups, group_ids, verdict);
            let mut seen_dismissed: HashSet<String> =
                st.dismissed_alert_ids.iter().cloned().collect();
            let mut seen_proc: HashSet<String> =
                st.processed_alert_ids.iter().cloned().collect();
            for grp in &to_remove {
                for al in &grp.alerts {
                    if seen_dismissed.insert(al.alert_id.clone()) {
                        st.dismissed_alert_ids.push(al.alert_id.clone());
                    }
                    if seen_proc.insert(al.alert_id.clone()) {
                        st.processed_alert_ids.push(al.alert_id.clone());
                    }
                }
            }
            trim_seen_ids(&mut st.dismissed_alert_ids, MAX_SEEN_IDS);
            trim_seen_ids(&mut st.processed_alert_ids, MAX_SEEN_IDS);
            st.groups = remaining;
            self.save_state(&st).await;
            to_remove.len()
        } else {
            let mut b = self.batch24h.write().await;
            let (to_remove, remaining) = dismiss_groups_in_list(&b.groups, group_ids, verdict);
            b.groups = remaining;
            self.save_batch24h(&b).await;
            to_remove.len()
        };

        if is_queue {
            self.emit_state_event().await;
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "dismissedGroups": dismissed_groups,
                "snapshot": snap,
            }))
        } else {
            self.emit_batch24h_event().await;
            let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "dismissedGroups": dismissed_groups,
                "snapshot": snap,
            }))
        }
    }

    pub async fn update_groups_verdict(
        &self,
        is_queue: bool,
        group_ids: &[String],
        verdict: &str,
    ) -> Result<Value, AppError> {
        let normalized = verdict.trim().to_ascii_uppercase();
        if !matches!(
            normalized.as_str(),
            "TRUE_POSITIVE" | "NEEDS_REVIEW" | "FALSE_POSITIVE"
        ) {
            return Err(AppError::bad_request(
                "Outcome harus TRUE_POSITIVE, NEEDS_REVIEW, atau FALSE_POSITIVE.",
            ));
        }

        let id_set: HashSet<String> = group_ids
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if id_set.is_empty() {
            return Err(AppError::bad_request(
                "Pilih minimal 1 grup untuk diubah outcome-nya.",
            ));
        }

        let updated = if is_queue {
            let mut st = self.state.write().await;
            let cnt = apply_verdict_to_groups(&mut st.groups, &id_set, &normalized);
            if cnt == 0 {
                return Err(AppError::not_found("Grup tidak ditemukan di antrean."));
            }
            self.save_state(&st).await;
            cnt
        } else {
            let mut b = self.batch24h.write().await;
            let cnt = apply_verdict_to_groups(&mut b.groups, &id_set, &normalized);
            if cnt == 0 {
                return Err(AppError::not_found(
                    "Grup tidak ditemukan di daftar Tarik 24 Jam.",
                ));
            }
            self.save_batch24h(&b).await;
            cnt
        };

        if is_queue {
            self.emit_state_event().await;
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "verdict": normalized,
                "updatedGroups": updated,
                "snapshot": snap,
            }))
        } else {
            self.emit_batch24h_event().await;
            let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "verdict": normalized,
                "updatedGroups": updated,
                "snapshot": snap,
            }))
        }
    }

    pub async fn reset_queue(&self, watermark_iso: Option<&str>) -> Value {
        self.bump_poll_epoch();
        let new_watermark = watermark_iso
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| parse_iso_ms(s).map(format_ms_iso))
            .unwrap_or_else(now_iso);

        let cleared_groups = {
            let mut st = self.state.write().await;
            let cleared = st.groups.len();
            let mut seen_proc: HashSet<String> =
                st.processed_alert_ids.iter().cloned().collect();
            let alert_ids: Vec<String> = st
                .groups
                .iter()
                .flat_map(|g| g.alerts.iter().map(|a| a.alert_id.clone()))
                .collect();
            for aid in alert_ids {
                if seen_proc.insert(aid.clone()) {
                    st.processed_alert_ids.push(aid);
                }
            }
            trim_seen_ids(&mut st.processed_alert_ids, MAX_SEEN_IDS);
            st.groups.clear();
            st.watermark_timestamp = Some(new_watermark.clone());
            self.save_state(&st).await;
            cleared
        };

        self.emit_state_event().await;
        let snap = self.get_queue_snapshot(QueueFilters::default()).await;
        json!({
            "ok": true,
            "clearedGroups": cleared_groups,
            "watermarkTimestamp": new_watermark,
            "snapshot": snap,
        })
    }

    pub async fn purge_database(
        &self,
        clear_state: bool,
        include_history: bool,
        reset_watermark_to_now: bool,
    ) -> Value {
        if clear_state {
            self.bump_poll_epoch();
        }

        let (cleared_groups, cleared_processed, cleared_dismissed) = {
            let mut st = self.state.write().await;
            let cg = if clear_state { st.groups.len() } else { 0 };
            let cp = if clear_state {
                st.processed_alert_ids.len()
            } else {
                0
            };
            let cd = if clear_state {
                st.dismissed_alert_ids.len()
            } else {
                0
            };
            if clear_state {
                let ai_active = st.worker_status.ai_active;
                let ai_model = st.worker_status.ai_model.clone();
                *st = TriageState::default();
                st.worker_status.ai_active = ai_active;
                st.worker_status.ai_model = ai_model;
                if reset_watermark_to_now {
                    st.watermark_timestamp = Some(now_iso());
                }
                self.save_state(&st).await;
            }
            (cg, cp, cd)
        };

        let cleared_history = if include_history {
            let mut hist = self.case_history.write().await;
            let ch = hist.len();
            hist.clear();
            self.save_history(&hist).await;
            ch
        } else {
            0
        };

        self.emit_state_event().await;
        let snap = self.get_queue_snapshot(QueueFilters::default()).await;
        json!({
            "ok": true,
            "clearState": clear_state,
            "includeHistory": include_history,
            "clearedGroups": cleared_groups,
            "clearedProcessed": cleared_processed,
            "clearedDismissed": cleared_dismissed,
            "clearedHistory": cleared_history,
            "snapshot": snap,
        })
    }

    pub async fn ignore_and_exclude(
        &self,
        is_queue: bool,
        req: IgnoreAndExcludeInput,
    ) -> Result<Value, AppError> {
        let has_explicit = !req.rules.is_empty();
        let explicit_rules: Option<Vec<Value>> = if has_explicit {
            let mut parsed = Vec::new();
            for (i, rv) in req.rules.iter().enumerate() {
                if let Some(mut san) = sanitize_exclusion_rule_value(rv, i)
                    && san.enabled
                {
                    if san.source == "manual" {
                        san.source = "auto_ignore".into();
                    }
                    san.created_at = Some(now_iso());
                    if let Ok(v) = serde_json::to_value(&san) {
                        parsed.push(v);
                    }
                }
            }
            if parsed.is_empty() {
                return Err(AppError::bad_request(
                    "Minimal 1 rule exclude dengan pola valid harus dipilih.",
                ));
            }
            Some(parsed)
        } else {
            None
        };

        let current_list = if is_queue {
            self.state.read().await.groups.clone()
        } else {
            self.batch24h.read().await.groups.clone()
        };

        let outcome = {
            let mut cfg = self.config.write().await;
            let mut rules_copy = cfg.exclusion_rules.clone();
            let outcome = ignore_and_exclude_in_list(
                &current_list,
                req.group_id.as_deref(),
                &req.alert_ids,
                &req.group_ids,
                explicit_rules.as_deref(),
                is_queue,
                |cand| {
                    let cand_key = exclusion_dedup_key(&cand);
                    if let Some(existing) = rules_copy
                        .iter_mut()
                        .find(|r| exclusion_dedup_key(r) == cand_key)
                    {
                        existing.enabled = true;
                        return Ok((existing.clone(), true));
                    }
                    let mut new_rule = cand;
                    if new_rule.created_at.is_none() {
                        new_rule.created_at = Some(now_iso());
                    }
                    rules_copy.insert(0, new_rule.clone());
                    Ok((new_rule, false))
                },
            )?;
            cfg.exclusion_rules = rules_copy;
            cfg.updated_at = Some(now_iso());
            self.save_config(&cfg).await?;
            outcome
        };

        if is_queue {
            {
                let mut st = self.state.write().await;
                st.groups = outcome.next_list;
                let mut seen_proc: HashSet<String> =
                    st.processed_alert_ids.iter().cloned().collect();
                for (aid, entry) in outcome.newly_excluded_entries {
                    st.excluded_alert_map.insert(aid.clone(), entry);
                    if seen_proc.insert(aid.clone()) {
                        st.processed_alert_ids.push(aid);
                    }
                }
                trim_seen_ids(&mut st.processed_alert_ids, MAX_SEEN_IDS);
                self.save_state(&st).await;
            }
            self.emit_state_event().await;
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "rulesAdded": outcome.rules_added,
                "rulesExisting": outcome.rules_existing,
                "removedGroups": outcome.removed_groups,
                "removedAlerts": outcome.removed_alerts,
                "groupRemoved": outcome.group_removed,
                "snapshot": snap,
            }))
        } else {
            {
                let mut b = self.batch24h.write().await;
                b.groups = outcome.next_list;
                self.save_batch24h(&b).await;
            }
            self.emit_batch24h_event().await;
            let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "rulesAdded": outcome.rules_added,
                "rulesExisting": outcome.rules_existing,
                "removedGroups": outcome.removed_groups,
                "removedAlerts": outcome.removed_alerts,
                "groupRemoved": outcome.group_removed,
                "snapshot": snap,
            }))
        }
    }

    pub async fn suggest_exclusions(
        &self,
        is_queue: bool,
        req: SuggestExclusionInput,
    ) -> Result<Value, AppError> {
        let list = if is_queue {
            self.state.read().await.groups.clone()
        } else {
            self.batch24h.read().await.groups.clone()
        };
        let (alerts, tenant, title) = resolve_alerts_for_exclusion(
            &list,
            req.group_id.as_deref(),
            &req.group_ids,
            &req.alert_ids,
        )?;
        let raw_values: Vec<Value> = alerts
            .iter()
            .map(|a| a.raw_wazuh_alert.clone())
            .collect();
        let rules = derive_exclusion_rules_from_alerts(&raw_values, &title, &tenant);
        Ok(json!({
            "ok": true,
            "tenant": tenant,
            "rules": rules,
        }))
    }

    pub async fn ai_suggest_exclusions(
        &self,
        is_queue: bool,
        req: SuggestExclusionInput,
    ) -> Result<AiSuggestExclusionsResult, AppError> {
        let cfg = self.config.read().await.clone();
        let list = if is_queue {
            self.state.read().await.groups.clone()
        } else {
            self.batch24h.read().await.groups.clone()
        };
        let (alerts, tenant, title) = resolve_alerts_for_exclusion(
            &list,
            req.group_id.as_deref(),
            &req.group_ids,
            &req.alert_ids,
        )?;

        let sample_ips: Vec<String> = alerts
            .iter()
            .map(|a| extract_src_ip(&a.raw_wazuh_alert))
            .filter(|ip| !ip.is_empty())
            .collect();
        let ip_intel = self.ip_intel.lookup_ips(&cfg.ip_intel, &sample_ips).await;

        self.ollama
            .ai_suggest_exclusions(&cfg.ollama, &alerts, &tenant, &title, &ip_intel, |raw| {
                resolve_tenant(raw, &cfg.wazuh.tenant_mapping, &cfg.known_tenants)
            })
            .await
    }

    pub async fn list_exclusion_rules(&self, tenant: Option<&str>, q: Option<&str>) -> Value {
        let cfg = self.config.read().await;
        let t_filter = tenant.unwrap_or("").trim().to_ascii_lowercase();
        let q_filter = q.unwrap_or("").trim().to_ascii_lowercase();
        let rules: Vec<ExclusionRule> = cfg
            .exclusion_rules
            .iter()
            .filter(|r| {
                if !t_filter.is_empty() && r.tenant.to_ascii_lowercase() != t_filter {
                    return false;
                }
                if !q_filter.is_empty() {
                    let hay = format!(
                        "{} {} {} {} {} {}",
                        r.id, r.tenant, r.target, r.pattern, r.user_agent, r.note
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(&q_filter) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        json!({
            "ok": true,
            "total": rules.len(),
            "rules": rules,
        })
    }

    pub async fn add_exclusion_rule(&self, raw: Value) -> Result<(bool, Value), AppError> {
        let cfg_snap = self.config.read().await.clone();
        let mut san = if raw.get("rawAlert").is_some()
            || raw
                .get("alerts")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        {
            let list: Vec<Value> = if let Some(arr) = raw.get("alerts").and_then(Value::as_array)
                && !arr.is_empty()
            {
                arr.iter()
                    .map(|item| {
                        item.get("raw_wazuh_alert")
                            .cloned()
                            .unwrap_or_else(|| item.clone())
                    })
                    .collect()
            } else if let Some(ra) = raw.get("rawAlert") {
                vec![
                    ra.get("raw_wazuh_alert")
                        .cloned()
                        .unwrap_or_else(|| ra.clone()),
                ]
            } else {
                Vec::new()
            };
            let first_raw = list.first().cloned().unwrap_or_else(|| json!({}));
            let explicit_t = raw
                .get("tenant")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let resolved_t = explicit_t.map(ToOwned::to_owned).unwrap_or_else(|| {
                resolve_tenant(
                    &first_raw,
                    &cfg_snap.wazuh.tenant_mapping,
                    &cfg_snap.known_tenants,
                )
            });
            let fallback_title = raw
                .get("fallbackTitle")
                .and_then(Value::as_str)
                .unwrap_or("");
            derive_exclusion_rule_from_alerts(&list, fallback_title, &resolved_t).ok_or_else(
                || {
                    AppError::bad_request(
                        "Tidak dapat mendeteksi pola exclusion otomatis dari alert tersebut.",
                    )
                },
            )?
        } else {
            sanitize_exclusion_rule_value(&raw, 0).ok_or_else(|| {
                AppError::bad_request("Pattern exclusion wajib diisi dan valid.")
            })?
        };

        san.created_at = Some(now_iso());
        let key = exclusion_dedup_key(&san);
        let (already_existed, rule, all_rules) = {
            let mut cfg = self.config.write().await;
            if let Some(existing) = cfg
                .exclusion_rules
                .iter_mut()
                .find(|r| exclusion_dedup_key(r) == key)
            {
                existing.enabled = san.enabled;
                if !san.note.is_empty() {
                    existing.note = san.note.clone();
                }
                let out = existing.clone();
                cfg.updated_at = Some(now_iso());
                self.save_config(&cfg).await?;
                (true, out, cfg.exclusion_rules.clone())
            } else {
                cfg.exclusion_rules.insert(0, san.clone());
                cfg.updated_at = Some(now_iso());
                self.save_config(&cfg).await?;
                (false, san, cfg.exclusion_rules.clone())
            }
        };

        self.emit_state_event().await;
        Ok((
            already_existed,
            json!({
                "ok": true,
                "rule": rule,
                "alreadyExisted": already_existed,
                "total": all_rules.len(),
                "rules": all_rules,
            }),
        ))
    }

    pub async fn update_exclusion_rule(&self, id: &str, patch: Value) -> Result<Value, AppError> {
        let Some(obj) = patch.as_object() else {
            return Err(AppError::bad_request(
                "Body update exclusion harus JSON object.",
            ));
        };
        let target_id = id.trim();
        let (updated, all_rules) = {
            let mut cfg = self.config.write().await;
            let idx = cfg
                .exclusion_rules
                .iter()
                .position(|r| r.id == target_id)
                .ok_or_else(|| AppError::not_found("Aturan exclude tidak ditemukan."))?;

            let cur_source = cfg.exclusion_rules[idx].source.clone();
            let cur_created = cfg.exclusion_rules[idx].created_at.clone();
            let mut cur_val = serde_json::to_value(&cfg.exclusion_rules[idx])
                .map_err(|e| AppError::with_status(500, e.to_string()))?;
            if let Some(cur_obj) = cur_val.as_object_mut() {
                for (k, v) in obj {
                    cur_obj.insert(k.clone(), v.clone());
                }
                cur_obj.insert("id".into(), Value::String(target_id.to_owned()));
                cur_obj.insert("source".into(), Value::String(cur_source));
            }
            let mut san = sanitize_exclusion_rule_value(&cur_val, idx).ok_or_else(|| {
                AppError::bad_request("Pola exclusion rule tidak boleh kosong.")
            })?;
            san.created_at = cur_created;
            cfg.exclusion_rules[idx] = san.clone();
            cfg.updated_at = Some(now_iso());
            self.save_config(&cfg).await?;
            (san, cfg.exclusion_rules.clone())
        };
        self.emit_state_event().await;
        Ok(json!({
            "ok": true,
            "rule": updated,
            "total": all_rules.len(),
            "rules": all_rules,
        }))
    }

    pub async fn delete_exclusion_rule(&self, id: &str) -> Result<Value, AppError> {
        let target_id = id.trim();
        let (removed, has_same_pattern_remaining, all_rules) = {
            let mut cfg = self.config.write().await;
            let Some(pos) = cfg.exclusion_rules.iter().position(|r| r.id == target_id) else {
                return Err(AppError::not_found("Aturan exclude tidak ditemukan."));
            };
            let removed = cfg.exclusion_rules.remove(pos);
            let same_pattern = cfg
                .exclusion_rules
                .iter()
                .any(|r| r.pattern == removed.pattern);
            cfg.updated_at = Some(now_iso());
            self.save_config(&cfg).await?;
            (removed, same_pattern, cfg.exclusion_rules.clone())
        };

        {
            let mut st = self.state.write().await;
            let to_prune: HashSet<String> = st
                .excluded_alert_map
                .iter()
                .filter_map(|(aid, entry)| {
                    let match_by_id = !entry.rule_id.is_empty() && entry.rule_id == target_id;
                    let match_legacy = entry.rule_id.is_empty()
                        && entry.rule_label == removed.pattern
                        && !has_same_pattern_remaining;
                    if match_by_id || match_legacy {
                        Some(aid.clone())
                    } else {
                        None
                    }
                })
                .collect();
            if !to_prune.is_empty() {
                st.excluded_alert_map.retain(|aid, _| !to_prune.contains(aid));
                st.processed_alert_ids.retain(|aid| !to_prune.contains(aid));
                self.save_state(&st).await;
            }
        }

        self.emit_state_event().await;
        Ok(json!({
            "ok": true,
            "deletedId": target_id,
            "total": all_rules.len(),
            "rules": all_rules,
        }))
    }

    pub async fn promote_to_case(
        &self,
        is_queue: bool,
        req: PromoteRequest,
        actor: Option<String>,
    ) -> Result<Value, AppError> {
        let cfg = self.config.read().await.clone();
        let source_groups = if is_queue {
            self.state.read().await.groups.clone()
        } else {
            self.batch24h.read().await.groups.clone()
        };

        let collected = collect_alerts_for_promote(&req, &source_groups, &cfg)?;
        let alerts = collected.alerts;
        let tenant = collected.tenant;
        let incident_title = collected.incident_title;
        let verdict = collected.verdict;
        let selected_group_ids = collected.selected_group_ids;

        let workspace = req
            .workspace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("soc")
            .to_owned();
        let created_by = actor.or_else(|| req.created_by.clone());

        let alert_ips: Vec<String> = alerts
            .iter()
            .map(|a| extract_src_ip(&a.raw_wazuh_alert))
            .filter(|ip| !ip.is_empty())
            .collect();
        let mut group_intel: Vec<IpIntelSummary> = Vec::new();
        for g in &source_groups {
            if selected_group_ids.contains(&g.group_id) && !g.ip_intel.is_empty() {
                group_intel = merge_ip_intel_lists(&group_intel, &g.ip_intel);
            }
        }
        if !alert_ips.is_empty() {
            let ip_set: HashSet<&str> = alert_ips.iter().map(String::as_str).collect();
            group_intel.retain(|entry| ip_set.contains(entry.ip.as_str()));
            if cfg.ip_intel.enabled {
                let looked_up = self.ip_intel.lookup_ips(&cfg.ip_intel, &alert_ips).await;
                if !looked_up.is_empty() {
                    let fetched: Vec<IpIntelSummary> = looked_up.into_values().collect();
                    group_intel = merge_ip_intel_lists(&group_intel, &fetched);
                }
            }
        }

        let (stored_handoff, history_entry) = build_handoff_and_history(HandoffBuildInput {
            alerts: &alerts,
            tenant: &tenant,
            workspace: &workspace,
            incident_title: &incident_title,
            verdict: &verdict,
            created_by,
            iris_case_id: req.iris_case_id.clone(),
            iris_ticket_number: req.iris_ticket_number.clone(),
            ip_intel: group_intel,
        });

        let token = stored_handoff.payload.token.clone();
        let chunks = stored_handoff.payload.chunks.clone();
        let handoff_ip_intel = stored_handoff.payload.ip_intel.clone();
        let handoff_ip_intel_summary = stored_handoff.payload.ip_intel_summary.clone();
        let chunk_count = chunks.len();

        {
            let mut hmap = self.handoffs.write().await;
            hmap.insert(token.clone(), stored_handoff);
            prune_handoffs(&mut hmap);
        }

        {
            let mut hist = self.case_history.write().await;
            hist.insert(0, history_entry.clone());
            if hist.len() > MAX_CASE_HISTORY {
                hist.truncate(MAX_CASE_HISTORY);
            }
            self.save_history(&hist).await;
        }

        let promoted_ids: Vec<String> = alerts.iter().map(|a| a.alert_id.clone()).collect();
        let should_reset_wm = req.reset_watermark.unwrap_or(false);

        if is_queue {
            let wm_ts = {
                let mut st = self.state.write().await;
                let mut seen_case: HashSet<String> =
                    st.case_created_alert_ids.iter().cloned().collect();
                let mut seen_proc: HashSet<String> =
                    st.processed_alert_ids.iter().cloned().collect();
                for aid in &promoted_ids {
                    if seen_case.insert(aid.clone()) {
                        st.case_created_alert_ids.push(aid.clone());
                    }
                    if seen_proc.insert(aid.clone()) {
                        st.processed_alert_ids.push(aid.clone());
                    }
                }

                if should_reset_wm {
                    let rest_ids: Vec<String> = st
                        .groups
                        .iter()
                        .flat_map(|g| g.alerts.iter().map(|a| a.alert_id.clone()))
                        .collect();
                    for aid in rest_ids {
                        if seen_proc.insert(aid.clone()) {
                            st.processed_alert_ids.push(aid);
                        }
                    }
                    st.groups.clear();
                    st.watermark_timestamp = Some(now_iso());
                } else if !selected_group_ids.is_empty() {
                    let promoted_set: HashSet<String> = promoted_ids.iter().cloned().collect();
                    let gids: Vec<String> = selected_group_ids.into_iter().collect();
                    let mut next = Vec::with_capacity(st.groups.len());
                    for mut grp in st.groups.drain(..) {
                        if gids.contains(&grp.group_id) {
                            grp.alerts.retain(|a| !promoted_set.contains(&a.alert_id));
                            if !grp.alerts.is_empty() {
                                crate::services::triage::grouping::recompute_group_metadata(
                                    &mut grp,
                                );
                                next.push(grp);
                            }
                        } else {
                            next.push(grp);
                        }
                    }
                    st.groups = next;
                }

                trim_seen_ids(&mut st.case_created_alert_ids, MAX_SEEN_IDS);
                trim_seen_ids(&mut st.processed_alert_ids, MAX_SEEN_IDS);
                self.save_state(&st).await;
                st.watermark_timestamp.clone()
            };

            self.emit_state_event().await;
            let snap = self.get_queue_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "handoffToken": token,
                "tenant": tenant,
                "incidentTitle": incident_title,
                "chunkCount": chunk_count,
                "chunks": chunks,
                "ipIntel": handoff_ip_intel,
                "ipIntelSummary": handoff_ip_intel_summary,
                "watermarkTimestamp": wm_ts,
                "historyEntry": history_entry,
                "snapshot": snap,
            }))
        } else {
            let wm_ts = {
                let mut st = self.state.write().await;
                let mut seen_case: HashSet<String> =
                    st.case_created_alert_ids.iter().cloned().collect();
                for aid in &promoted_ids {
                    if seen_case.insert(aid.clone()) {
                        st.case_created_alert_ids.push(aid.clone());
                    }
                }
                trim_seen_ids(&mut st.case_created_alert_ids, MAX_SEEN_IDS);
                self.save_state(&st).await;
                st.watermark_timestamp.clone()
            };

            if !selected_group_ids.is_empty() {
                let mut b = self.batch24h.write().await;
                let promoted_set: HashSet<String> = promoted_ids.iter().cloned().collect();
                let gids: Vec<String> = selected_group_ids.into_iter().collect();
                let mut next = Vec::with_capacity(b.groups.len());
                for mut grp in b.groups.drain(..) {
                    if gids.contains(&grp.group_id) {
                        grp.alerts.retain(|a| !promoted_set.contains(&a.alert_id));
                        if !grp.alerts.is_empty() {
                            crate::services::triage::grouping::recompute_group_metadata(&mut grp);
                            next.push(grp);
                        }
                    } else {
                        next.push(grp);
                    }
                }
                b.groups = next;
                self.save_batch24h(&b).await;
            }

            self.emit_batch24h_event().await;
            self.emit_state_event().await;
            let snap = self.get_batch24h_snapshot(QueueFilters::default()).await;
            Ok(json!({
                "ok": true,
                "handoffToken": token,
                "tenant": tenant,
                "incidentTitle": incident_title,
                "chunkCount": chunk_count,
                "chunks": chunks,
                "ipIntel": handoff_ip_intel,
                "ipIntelSummary": handoff_ip_intel_summary,
                "watermarkTimestamp": wm_ts,
                "historyEntry": history_entry,
                "snapshot": snap,
            }))
        }
    }

    pub async fn get_handoff(&self, token: &str) -> Result<HandoffPayload, AppError> {
        let key = token.trim();
        let mut map = self.handoffs.write().await;
        prune_handoffs(&mut map);
        map.get(key).map(|s| s.payload.clone()).ok_or_else(|| {
            AppError::not_found("Handoff token tidak ditemukan atau sudah kedaluwarsa")
        })
    }

    pub async fn list_case_history(&self, query: HistoryQuery) -> HistoryListResponse {
        let hist = self.case_history.read().await;
        let t_filter = query.tenant.trim().to_ascii_lowercase();
        let q_filter = query.q.trim().to_ascii_lowercase();
        let limit = if query.limit == 0 {
            200
        } else {
            query.limit.clamp(1, 500)
        };

        let filtered: Vec<CaseHistoryEntry> = hist
            .iter()
            .filter(|h| {
                if !t_filter.is_empty() && h.tenant.to_ascii_lowercase() != t_filter {
                    return false;
                }
                if !q_filter.is_empty() {
                    let hay = format!(
                        "{} {} {} {} {} {} {}",
                        h.history_id,
                        h.tenant,
                        h.incident_title,
                        h.iris_case_id.as_deref().unwrap_or(""),
                        h.iris_ticket_number.as_deref().unwrap_or(""),
                        h.agents.join(" "),
                        h.source_ips.join(" "),
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(&q_filter) {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect();

        HistoryListResponse {
            ok: true,
            total: filtered.len(),
            items: filtered,
        }
    }

    pub async fn fetch_history_wazuh_details(
        &self,
        history_id: &str,
    ) -> Result<FetchByIdsResult, AppError> {
        let hid = history_id.trim();
        let entry = self
            .case_history
            .read()
            .await
            .iter()
            .find(|h| h.history_id == hid)
            .cloned()
            .ok_or_else(|| AppError::not_found("Riwayat case tidak ditemukan."))?;

        let wazuh_cfg = self.config.read().await.wazuh.clone();
        fetch_wazuh_by_ids(&wazuh_cfg, &entry.wazuh_alert_ids).await
    }

    pub async fn list_evaluations(&self, query: AiEvalQuery) -> AiEvaluationsResponse {
        let all_evals = self.evaluations.read().await.clone();
        let m_filter = query.model.trim().to_ascii_lowercase();
        let t_filter = query.tenant.trim().to_ascii_lowercase();
        let s_filter = query.status.trim().to_ascii_lowercase();
        let q_filter = query.q.trim().to_ascii_lowercase();

        let mut model_set = BTreeSet::new();
        let mut tenant_set = BTreeSet::new();
        for ev in &all_evals {
            if !ev.ai_model.trim().is_empty() {
                model_set.insert(ev.ai_model.trim().to_owned());
            }
            if !ev.tenant.trim().is_empty() {
                tenant_set.insert(ev.tenant.trim().to_owned());
            }
        }

        let matches_filters = |ev: &AiEvaluationEntry| -> bool {
            if !m_filter.is_empty() && ev.ai_model.trim().to_ascii_lowercase() != m_filter {
                return false;
            }
            if !t_filter.is_empty() && ev.tenant.trim().to_ascii_lowercase() != t_filter {
                return false;
            }
            if s_filter == "correct" && !ev.is_correct {
                return false;
            }
            if s_filter == "incorrect" && ev.is_correct {
                return false;
            }
            if !q_filter.is_empty() {
                let hay = format!(
                    "{} {} {} {} {} {} {} {}",
                    ev.incident_title,
                    ev.tenant,
                    ev.ai_model,
                    ev.ai_verdict,
                    ev.analyst_verdict,
                    ev.note,
                    ev.rule_ids.join(" "),
                    ev.evaluated_by,
                )
                .to_ascii_lowercase();
                if !hay.contains(&q_filter) {
                    return false;
                }
            }
            true
        };

        let items: Vec<AiEvaluationEntry> = all_evals
            .iter()
            .filter(|ev| matches_filters(ev))
            .cloned()
            .collect();

        let mut total_evaluated = 0usize;
        let mut correct_count = 0usize;
        let mut score_sum = 0usize;
        let mut tp_pred_total = 0usize;
        let mut tp_pred_correct = 0usize;
        let mut actual_tp_total = 0usize;
        let mut tp_hits = 0usize;
        let mut escalated_tp_hits = 0usize;
        let mut false_negative_count = 0usize;
        let mut false_positive_overcall_count = 0usize;
        let mut confusion = AiEvalConfusion::default();

        #[derive(Default)]
        struct ModelAgg {
            total: usize,
            correct: usize,
            score_sum: usize,
            actual_tp_total: usize,
            tp_hits: usize,
            escalated_tp_hits: usize,
            false_negatives: usize,
            false_positives: usize,
        }
        let mut model_aggs: HashMap<String, ModelAgg> = HashMap::new();

        for ev in &items {
            total_evaluated += 1;
            score_sum += ev.score as usize;
            if ev.is_correct {
                correct_count += 1;
            }
            let ai_v = ev.ai_verdict.as_str();
            let an_v = ev.analyst_verdict.as_str();
            let is_fn = ai_v != "TRUE_POSITIVE" && an_v == "TRUE_POSITIVE";
            let is_fp = ai_v == "TRUE_POSITIVE" && an_v != "TRUE_POSITIVE";
            if ai_v == "TRUE_POSITIVE" {
                tp_pred_total += 1;
                if an_v == "TRUE_POSITIVE" {
                    tp_pred_correct += 1;
                }
            }
            if an_v == "TRUE_POSITIVE" {
                actual_tp_total += 1;
                if ai_v == "TRUE_POSITIVE" {
                    tp_hits += 1;
                }
                if ai_v != "FALSE_POSITIVE" {
                    escalated_tp_hits += 1;
                }
            }
            if is_fn {
                false_negative_count += 1;
            }
            if is_fp {
                false_positive_overcall_count += 1;
            }

            match (ai_v, an_v) {
                ("TRUE_POSITIVE", "TRUE_POSITIVE") => confusion.tp_as_tp += 1,
                ("TRUE_POSITIVE", "NEEDS_REVIEW") => confusion.tp_as_review += 1,
                ("TRUE_POSITIVE", "FALSE_POSITIVE") => confusion.tp_as_fp += 1,
                ("NEEDS_REVIEW", "TRUE_POSITIVE") => confusion.review_as_tp += 1,
                ("NEEDS_REVIEW", "NEEDS_REVIEW") => confusion.review_as_review += 1,
                ("NEEDS_REVIEW", "FALSE_POSITIVE") => confusion.review_as_fp += 1,
                ("FALSE_POSITIVE", "TRUE_POSITIVE") => confusion.fp_as_tp += 1,
                ("FALSE_POSITIVE", "NEEDS_REVIEW") => confusion.fp_as_review += 1,
                ("FALSE_POSITIVE", "FALSE_POSITIVE") => confusion.fp_as_fp += 1,
                _ => {}
            }

            let m_key = if ev.ai_model.trim().is_empty() {
                "(tidak tercatat)".to_owned()
            } else {
                ev.ai_model.trim().to_owned()
            };
            let agg = model_aggs.entry(m_key).or_default();
            agg.total += 1;
            if ev.is_correct {
                agg.correct += 1;
            }
            agg.score_sum += ev.score as usize;
            if an_v == "TRUE_POSITIVE" {
                agg.actual_tp_total += 1;
                if ai_v == "TRUE_POSITIVE" {
                    agg.tp_hits += 1;
                }
                if ai_v != "FALSE_POSITIVE" {
                    agg.escalated_tp_hits += 1;
                }
            }
            if is_fn {
                agg.false_negatives += 1;
            }
            if is_fp {
                agg.false_positives += 1;
            }
        }

        let round1 = |num: f64| -> f64 { (num * 10.0).round() / 10.0 };
        let round2 = |num: f64| -> f64 { (num * 100.0).round() / 100.0 };

        let incorrect_count = total_evaluated.saturating_sub(correct_count);
        let accuracy_pct = if total_evaluated > 0 {
            round1((correct_count as f64 / total_evaluated as f64) * 100.0)
        } else {
            0.0
        };
        let avg_score = if total_evaluated > 0 {
            round2(score_sum as f64 / total_evaluated as f64)
        } else {
            0.0
        };
        let tp_precision_pct = if tp_pred_total > 0 {
            round1((tp_pred_correct as f64 / tp_pred_total as f64) * 100.0)
        } else {
            0.0
        };
        let tp_recall_pct = if actual_tp_total > 0 {
            round1((tp_hits as f64 / actual_tp_total as f64) * 100.0)
        } else {
            0.0
        };
        let escalation_recall_pct = if actual_tp_total > 0 {
            round1((escalated_tp_hits as f64 / actual_tp_total as f64) * 100.0)
        } else {
            0.0
        };

        let mut by_model: Vec<AiEvalModelRow> = model_aggs
            .into_iter()
            .map(|(model, agg)| AiEvalModelRow {
                model,
                total: agg.total,
                correct: agg.correct,
                incorrect: agg.total.saturating_sub(agg.correct),
                accuracy_pct: if agg.total > 0 {
                    round1((agg.correct as f64 / agg.total as f64) * 100.0)
                } else {
                    0.0
                },
                avg_score: if agg.total > 0 {
                    round2(agg.score_sum as f64 / agg.total as f64)
                } else {
                    0.0
                },
                tp_recall_pct: if agg.actual_tp_total > 0 {
                    round1((agg.tp_hits as f64 / agg.actual_tp_total as f64) * 100.0)
                } else {
                    0.0
                },
                escalation_recall_pct: if agg.actual_tp_total > 0 {
                    round1((agg.escalated_tp_hits as f64 / agg.actual_tp_total as f64) * 100.0)
                } else {
                    0.0
                },
                false_negatives: agg.false_negatives,
                false_positives: agg.false_positives,
            })
            .collect();
        by_model.sort_by(|a, b| {
            b.total
                .cmp(&a.total)
                .then_with(|| b.accuracy_pct.total_cmp(&a.accuracy_pct))
                .then_with(|| a.model.cmp(&b.model))
        });

        let eval_by_gid: HashMap<&str, &AiEvaluationEntry> = all_evals
            .iter()
            .map(|e| (e.group_id.as_str(), e))
            .collect();

        let fallback_model = self.config.read().await.ollama.model.clone();
        let queue_groups = self.state.read().await.groups.clone();
        let batch_groups = self.batch24h.read().await.groups.clone();

        let mut pending_groups = Vec::new();
        for (source, list) in [("queue", queue_groups), ("batch24h", batch_groups)] {
            for g in list {
                if g.unanalyzed {
                    continue;
                }
                let eff_model = if g.ai_model.trim().is_empty() {
                    fallback_model.clone()
                } else {
                    g.ai_model.trim().to_owned()
                };
                if !eff_model.is_empty() {
                    model_set.insert(eff_model.clone());
                }
                if !g.tenant_mapped.trim().is_empty() {
                    tenant_set.insert(g.tenant_mapped.trim().to_owned());
                }
                if !m_filter.is_empty() && eff_model.to_ascii_lowercase() != m_filter {
                    continue;
                }
                if !t_filter.is_empty() && g.tenant_mapped.trim().to_ascii_lowercase() != t_filter {
                    continue;
                }
                if !q_filter.is_empty() {
                    let hay = format!(
                        "{} {} {} {} {}",
                        g.incident_title,
                        g.tenant_mapped,
                        eff_model,
                        g.ai_reasoning,
                        g.rule_ids.join(" "),
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(&q_filter) {
                        continue;
                    }
                }
                let existing = eval_by_gid.get(g.group_id.as_str());
                pending_groups.push(AiEvalPendingGroup {
                    group_id: g.group_id,
                    source: source.to_owned(),
                    tenant: g.tenant_mapped,
                    incident_title: g.incident_title,
                    ai_verdict: existing
                        .map(|e| e.ai_verdict.clone())
                        .unwrap_or_else(|| g.verdict.clone()),
                    ai_model: existing
                        .map(|e| e.ai_model.clone())
                        .unwrap_or(eff_model),
                    max_rule_level: g.max_rule_level,
                    severity_label: g.severity_label,
                    alert_count: g.alert_count,
                    rule_ids: g.rule_ids,
                    ai_reasoning: g.ai_reasoning,
                    last_seen: g.last_seen,
                    evaluated: existing.is_some(),
                    existing_analyst_verdict: existing.map(|e| e.analyst_verdict.clone()),
                    existing_score: existing.map(|e| e.score),
                });
            }
        }
        pending_groups.sort_by(|a, b| a.evaluated.cmp(&b.evaluated).then_with(|| b.last_seen.cmp(&a.last_seen)));

        AiEvaluationsResponse {
            ok: true,
            summary: AiEvalSummary {
                total_evaluated,
                correct_count,
                incorrect_count,
                accuracy_pct,
                avg_score,
                tp_precision_pct,
                tp_recall_pct,
                escalation_recall_pct,
                false_negative_count,
                false_positive_overcall_count,
            },
            by_model,
            confusion,
            models: model_set.into_iter().collect(),
            tenants: tenant_set.into_iter().collect(),
            items,
            pending_groups,
        }
    }

    pub async fn save_evaluation(
        self: &Arc<Self>,
        input: SaveEvaluationInput,
        actor: Option<String>,
    ) -> Result<Value, AppError> {
        let gid = input.group_id.trim().to_owned();
        if gid.is_empty() {
            return Err(AppError::bad_request("groupId wajib diisi."));
        }
        let analyst_verdict = input.analyst_verdict.trim().to_ascii_uppercase();
        if !VALID_VERDICTS.contains(&analyst_verdict.as_str()) {
            return Err(AppError::bad_request(
                "Verdict analis harus TRUE_POSITIVE, NEEDS_REVIEW, atau FALSE_POSITIVE.",
            ));
        }

        let prefer_batch = input
            .source
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("batch24h"));

        let (found_source, grp) = if prefer_batch {
            if let Some(g) = self.batch24h.read().await.groups.iter().find(|g| g.group_id == gid).cloned() {
                ("batch24h".to_owned(), g)
            } else if let Some(g) = self.state.read().await.groups.iter().find(|g| g.group_id == gid).cloned() {
                ("queue".to_owned(), g)
            } else {
                return Err(AppError::not_found("Grup triage tidak ditemukan untuk dinilai."));
            }
        } else if let Some(g) = self.state.read().await.groups.iter().find(|g| g.group_id == gid).cloned() {
            ("queue".to_owned(), g)
        } else if let Some(g) = self.batch24h.read().await.groups.iter().find(|g| g.group_id == gid).cloned() {
            ("batch24h".to_owned(), g)
        } else {
            return Err(AppError::not_found("Grup triage tidak ditemukan untuk dinilai."));
        };

        let fallback_model = self.config.read().await.ollama.model.clone();
        let now_str = now_iso();
        let note = input.note.unwrap_or_default().trim().to_owned();
        let evaluated_by = actor
            .map(|a| a.trim().to_owned())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| "analis".to_owned());

        let entry = {
            let mut list = self.evaluations.write().await;
            let existing = list.iter().find(|e| e.group_id == gid).cloned();
            let orig_ai_verdict = existing
                .as_ref()
                .map(|e| e.ai_verdict.clone())
                .unwrap_or_else(|| grp.verdict.clone());
            let eff_model = existing
                .as_ref()
                .map(|e| e.ai_model.clone())
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| {
                    if !grp.ai_model.trim().is_empty() {
                        grp.ai_model.trim().to_owned()
                    } else {
                        fallback_model
                    }
                });
            let is_correct = orig_ai_verdict == analyst_verdict;
            let score = input
                .score
                .map(|s| s.clamp(1, 5))
                .unwrap_or(if is_correct { 5 } else { 2 });

            let entry = AiEvaluationEntry {
                id: existing
                    .as_ref()
                    .map(|e| e.id.clone())
                    .unwrap_or_else(|| format!("eval-{}", random_hex(4))),
                created_at: existing
                    .as_ref()
                    .map(|e| e.created_at.clone())
                    .unwrap_or_else(|| now_str.clone()),
                updated_at: now_str,
                group_id: gid.clone(),
                source: found_source.clone(),
                tenant: grp.tenant_mapped.clone(),
                incident_title: grp.incident_title.clone(),
                ai_model: eff_model,
                ai_verdict: orig_ai_verdict,
                analyst_verdict: analyst_verdict.clone(),
                is_correct,
                score,
                note,
                rule_ids: grp.rule_ids.clone(),
                alert_count: grp.alert_count,
                ai_reasoning: grp.ai_reasoning.clone(),
                evaluated_by,
            };

            list.retain(|e| e.group_id != gid);
            list.insert(0, entry.clone());
            if list.len() > MAX_AI_EVALUATIONS {
                list.truncate(MAX_AI_EVALUATIONS);
            }
            self.save_evaluations(&list).await;
            entry
        };

        let apply_verdict = input.apply_verdict.unwrap_or(true);
        let mut updated_snapshot = Value::Null;
        if apply_verdict && grp.verdict != analyst_verdict {
            if found_source == "batch24h" {
                {
                    let mut b = self.batch24h.write().await;
                    if let Some(target) = b.groups.iter_mut().find(|g| g.group_id == gid) {
                        target.verdict = analyst_verdict;
                    }
                    self.save_batch24h(&b).await;
                }
                self.emit_batch24h_event().await;
                updated_snapshot =
                    serde_json::to_value(self.get_batch24h_snapshot(QueueFilters::default()).await)
                        .unwrap_or(Value::Null);
            } else {
                {
                    let mut st = self.state.write().await;
                    if let Some(target) = st.groups.iter_mut().find(|g| g.group_id == gid) {
                        target.verdict = analyst_verdict;
                    }
                    self.save_state(&st).await;
                }
                self.emit_state_event().await;
                updated_snapshot =
                    serde_json::to_value(self.get_queue_snapshot(QueueFilters::default()).await)
                        .unwrap_or(Value::Null);
            }
        }

        let evaluations = self.list_evaluations(AiEvalQuery::default()).await;
        Ok(json!({
            "ok": true,
            "source": found_source,
            "evaluation": entry,
            "evaluations": evaluations,
            "snapshot": updated_snapshot,
        }))
    }

    pub async fn delete_evaluation(&self, id: &str) -> Result<Value, AppError> {
        let target_id = id.trim();
        {
            let mut list = self.evaluations.write().await;
            let before = list.len();
            list.retain(|e| e.id != target_id);
            if list.len() == before {
                return Err(AppError::not_found("Data penilaian tidak ditemukan."));
            }
            self.save_evaluations(&list).await;
        }
        Ok(json!({
            "ok": true,
            "evaluations": self.list_evaluations(AiEvalQuery::default()).await,
        }))
    }

    pub async fn get_pre_dropped_detail(
        &self,
        key: &str,
    ) -> Result<PreDroppedDetailResponse, AppError> {
        let target_key = key.trim();
        if target_key.is_empty() {
            return Err(AppError::bad_request("Parameter key wajib diisi."));
        }
        let mut entry = {
            let st = self.state.read().await;
            st.pre_dropped_summary
                .get(target_key)
                .cloned()
                .ok_or_else(|| AppError::not_found("Entri Pre-Skip tidak ditemukan."))?
        };

        let mut alerts = std::mem::take(&mut entry.sample_alerts);
        let mut fetched_from_wazuh = false;
        if alerts.is_empty() && !entry.rule_id.trim().is_empty() {
            let w_cfg = self.config.read().await.wazuh.clone();
            if !w_cfg.url.trim().is_empty()
                && let Ok(fetched) = fetch_wazuh_samples_by_rule_id(
                    &w_cfg,
                    &entry.rule_id,
                    MAX_PRE_DROPPED_SAMPLE_ALERTS,
                )
                .await
                && !fetched.is_empty()
            {
                alerts = fetched;
                fetched_from_wazuh = true;
            }
        }
        entry.sample_count = alerts.len().max(entry.sample_count);
        Ok(PreDroppedDetailResponse {
            ok: true,
            entry,
            alerts,
            fetched_from_wazuh,
        })
    }

    pub async fn get_embedding_dedup_detail(
        &self,
        key: &str,
    ) -> Result<EmbeddingDedupDetailResponse, AppError> {
        let target_key = key.trim();
        if target_key.is_empty() {
            return Err(AppError::bad_request("Parameter key wajib diisi."));
        }
        let mut entry = {
            let st = self.state.read().await;
            st.embedding_dedup_summary
                .get(target_key)
                .cloned()
                .ok_or_else(|| AppError::not_found("Entri Dedup tidak ditemukan."))?
        };
        let alerts = std::mem::take(&mut entry.sample_alerts);
        entry.sample_count = alerts.len().max(entry.sample_count);
        Ok(EmbeddingDedupDetailResponse {
            ok: true,
            entry,
            alerts,
        })
    }

    pub async fn get_diverted_group_detail(
        &self,
        lane: &str,
        key: &str,
    ) -> Result<DivertedGroupDetailResponse, AppError> {
        let target_key = key.trim();
        if target_key.is_empty() {
            return Err(AppError::bad_request("Parameter key wajib diisi."));
        }
        let lane_norm = lane.trim().to_ascii_lowercase();
        let mut entry = {
            let st = self.state.read().await;
            match lane_norm.as_str() {
                "diverted_a" => st.diverted_vuln_groups.get(target_key).cloned(),
                "diverted_b" => st.diverted_agent_health_groups.get(target_key).cloned(),
                _ => st
                    .diverted_vuln_groups
                    .get(target_key)
                    .or_else(|| st.diverted_agent_health_groups.get(target_key))
                    .cloned(),
            }
            .ok_or_else(|| AppError::not_found("Entri jalur dialihkan tidak ditemukan."))?
        };
        let alerts = std::mem::take(&mut entry.sample_alerts);
        entry.sample_count = alerts.len().max(entry.sample_count);
        Ok(DivertedGroupDetailResponse {
            ok: true,
            entry,
            alerts,
        })
    }

    pub async fn export_diverted_groups(&self, lane: &str) -> Value {
        let st = self.state.read().await;
        let lane_norm = lane.trim().to_ascii_lowercase();
        let strip = |map: &BTreeMap<String, DivertedGroupEntry>| -> Vec<DivertedGroupEntry> {
            let mut list: Vec<DivertedGroupEntry> = map
                .values()
                .cloned()
                .map(|mut e| {
                    e.sample_count = e.sample_alerts.len().max(e.sample_count);
                    e.sample_alerts.clear();
                    e
                })
                .collect();
            list.sort_by(|a, b| {
                b.bucket_label
                    .cmp(&a.bucket_label)
                    .then_with(|| b.alert_count.cmp(&a.alert_count))
            });
            list
        };
        let vuln_groups = if lane_norm == "diverted_b" {
            Vec::new()
        } else {
            strip(&st.diverted_vuln_groups)
        };
        let agent_health_groups = if lane_norm == "diverted_a" {
            Vec::new()
        } else {
            strip(&st.diverted_agent_health_groups)
        };
        json!({
            "ok": true,
            "generatedAt": now_iso(),
            "lane": if lane_norm.is_empty() { "all".to_owned() } else { lane_norm },
            "vulnerabilityReportCount": vuln_groups.len(),
            "vulnerabilityReport": vuln_groups,
            "agentHealthNotificationCount": agent_health_groups.len(),
            "agentHealthNotifications": agent_health_groups,
        })
    }

    pub fn normalize_tenant(raw: &str) -> String {
        normalize_tenant_scope(raw)
    }
}

fn merge_pre_dropped_entries(
    map: &mut BTreeMap<String, PreDroppedEntry>,
    incoming: Vec<PreDroppedEntry>,
) {
    for mut inc in incoming {
        match map.get_mut(&inc.key) {
            Some(existing) => {
                existing.count = existing.count.saturating_add(inc.count);
                existing.max_rule_level = existing.max_rule_level.max(inc.max_rule_level);
                if !inc.rule_description.is_empty() {
                    existing.rule_description = inc.rule_description;
                }
                if !inc.signals.is_empty() {
                    existing.signals = inc.signals;
                }
                if existing.sample_agent.is_empty() && !inc.sample_agent.is_empty() {
                    existing.sample_agent = inc.sample_agent;
                }
                if existing.sample_ip.is_empty() && !inc.sample_ip.is_empty() {
                    existing.sample_ip = inc.sample_ip;
                }
                if let Some(ref ts) = inc.last_seen
                    && existing.last_seen.as_ref().is_none_or(|cur| ts > cur)
                {
                    existing.last_seen = Some(ts.clone());
                }
                if !inc.sample_alerts.is_empty() {
                    let mut seen_ids: HashSet<String> = existing
                        .sample_alerts
                        .iter()
                        .map(|a| a.alert_id.clone())
                        .collect();
                    for al in inc.sample_alerts {
                        if seen_ids.insert(al.alert_id.clone()) {
                            existing.sample_alerts.push(al);
                        }
                    }
                    if existing.sample_alerts.len() > MAX_PRE_DROPPED_SAMPLE_ALERTS {
                        let drop_n = existing.sample_alerts.len() - MAX_PRE_DROPPED_SAMPLE_ALERTS;
                        existing.sample_alerts.drain(0..drop_n);
                    }
                }
                existing.sample_count = existing.sample_alerts.len().max(existing.sample_count);
            }
            None => {
                if inc.sample_alerts.len() > MAX_PRE_DROPPED_SAMPLE_ALERTS {
                    let drop_n = inc.sample_alerts.len() - MAX_PRE_DROPPED_SAMPLE_ALERTS;
                    inc.sample_alerts.drain(0..drop_n);
                }
                inc.sample_count = inc.sample_alerts.len().max(inc.sample_count);
                map.insert(inc.key.clone(), inc);
            }
        }
    }
    if map.len() > MAX_PRE_DROPPED_ENTRIES {
        let mut keys_ranked: Vec<(String, usize, String)> = map
            .values()
            .map(|e| (e.key.clone(), e.count, e.last_seen.clone().unwrap_or_default()))
            .collect();
        keys_ranked.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
        let drop_n = map.len() - MAX_PRE_DROPPED_ENTRIES;
        for (k, _, _) in keys_ranked.into_iter().take(drop_n) {
            map.remove(&k);
        }
    }
}

fn merge_embedding_dedup_entries(
    map: &mut BTreeMap<String, EmbeddingDedupEntry>,
    incoming: Vec<EmbeddingDedupEntry>,
) {
    for mut inc in incoming {
        match map.get_mut(&inc.key) {
            Some(existing) => {
                existing.merged_candidates = existing
                    .merged_candidates
                    .saturating_add(inc.merged_candidates);
                existing.merged_alerts = existing.merged_alerts.saturating_add(inc.merged_alerts);
                existing.similarity = existing.similarity.max(inc.similarity);
                if !inc.representative_desc.is_empty() {
                    existing.representative_desc = inc.representative_desc;
                }
                if !inc.merged_desc.is_empty() {
                    existing.merged_desc = inc.merged_desc;
                }
                if existing.sample_agent.is_empty() && !inc.sample_agent.is_empty() {
                    existing.sample_agent = inc.sample_agent;
                }
                if existing.sample_ip.is_empty() && !inc.sample_ip.is_empty() {
                    existing.sample_ip = inc.sample_ip;
                }
                if let Some(ref ts) = inc.last_seen
                    && existing.last_seen.as_ref().is_none_or(|cur| ts > cur)
                {
                    existing.last_seen = Some(ts.clone());
                }
                if !inc.sample_alerts.is_empty() {
                    let mut seen_ids: HashSet<String> = existing
                        .sample_alerts
                        .iter()
                        .map(|a| a.alert_id.clone())
                        .collect();
                    for al in inc.sample_alerts {
                        if seen_ids.insert(al.alert_id.clone()) {
                            existing.sample_alerts.push(al);
                        }
                    }
                    if existing.sample_alerts.len() > MAX_DEDUP_SAMPLE_ALERTS {
                        let drop_n = existing.sample_alerts.len() - MAX_DEDUP_SAMPLE_ALERTS;
                        existing.sample_alerts.drain(0..drop_n);
                    }
                }
                existing.sample_count = existing.sample_alerts.len().max(existing.sample_count);
            }
            None => {
                if inc.sample_alerts.len() > MAX_DEDUP_SAMPLE_ALERTS {
                    let drop_n = inc.sample_alerts.len() - MAX_DEDUP_SAMPLE_ALERTS;
                    inc.sample_alerts.drain(0..drop_n);
                }
                inc.sample_count = inc.sample_alerts.len().max(inc.sample_count);
                map.insert(inc.key.clone(), inc);
            }
        }
    }
    if map.len() > MAX_DEDUP_ENTRIES {
        let mut keys_ranked: Vec<(String, usize, String)> = map
            .values()
            .map(|e| {
                (
                    e.key.clone(),
                    e.merged_candidates,
                    e.last_seen.clone().unwrap_or_default(),
                )
            })
            .collect();
        keys_ranked.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
        let drop_n = map.len() - MAX_DEDUP_ENTRIES;
        for (k, _, _) in keys_ranked.into_iter().take(drop_n) {
            map.remove(&k);
        }
    }
}

fn merge_diverted_entries(
    map: &mut BTreeMap<String, DivertedGroupEntry>,
    incoming: Vec<DivertedGroupEntry>,
) {
    for mut inc in incoming {
        match map.get_mut(&inc.key) {
            Some(existing) => {
                existing.alert_count = existing.alert_count.saturating_add(inc.alert_count);
                existing.max_rule_level = existing.max_rule_level.max(inc.max_rule_level);
                for (rid, cnt) in inc.rule_counts {
                    *existing.rule_counts.entry(rid).or_insert(0) += cnt;
                }
                for desc in inc.rule_descriptions {
                    if !desc.is_empty()
                        && !existing.rule_descriptions.contains(&desc)
                        && existing.rule_descriptions.len() < 10
                    {
                        existing.rule_descriptions.push(desc);
                    }
                }
                if let Some(ref fs) = inc.first_seen
                    && existing.first_seen.as_ref().is_none_or(|cur| fs < cur)
                {
                    existing.first_seen = Some(fs.clone());
                }
                if let Some(ref ls) = inc.last_seen
                    && existing.last_seen.as_ref().is_none_or(|cur| ls > cur)
                {
                    existing.last_seen = Some(ls.clone());
                }
                for uv in inc.unique_values {
                    if existing.unique_values.len() >= 10 {
                        break;
                    }
                    if !uv.is_empty() && !existing.unique_values.contains(&uv) {
                        existing.unique_values.push(uv);
                    }
                }
                if !inc.sample_alerts.is_empty() {
                    let mut seen_ids: HashSet<String> = existing
                        .sample_alerts
                        .iter()
                        .map(|a| a.alert_id.clone())
                        .collect();
                    for al in inc.sample_alerts {
                        if seen_ids.insert(al.alert_id.clone()) {
                            existing.sample_alerts.push(al);
                        }
                    }
                    if existing.sample_alerts.len() > MAX_DIVERTED_SAMPLE_ALERTS {
                        let drop_n = existing.sample_alerts.len() - MAX_DIVERTED_SAMPLE_ALERTS;
                        existing.sample_alerts.drain(0..drop_n);
                    }
                }
                existing.sample_count = existing.sample_alerts.len().max(existing.sample_count);
            }
            None => {
                if inc.sample_alerts.len() > MAX_DIVERTED_SAMPLE_ALERTS {
                    let drop_n = inc.sample_alerts.len() - MAX_DIVERTED_SAMPLE_ALERTS;
                    inc.sample_alerts.drain(0..drop_n);
                }
                inc.sample_count = inc.sample_alerts.len().max(inc.sample_count);
                map.insert(inc.key.clone(), inc);
            }
        }
    }
    if map.len() > MAX_DIVERTED_ENTRIES {
        let mut keys_ranked: Vec<(String, String, usize)> = map
            .values()
            .map(|e| (e.key.clone(), e.bucket_label.clone(), e.alert_count))
            .collect();
        keys_ranked.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
        let drop_n = map.len() - MAX_DIVERTED_ENTRIES;
        for (k, _, _) in keys_ranked.into_iter().take(drop_n) {
            map.remove(&k);
        }
    }
}

fn merge_lane4_seen_24h(
    map: &mut BTreeMap<String, i64>,
    incoming: BTreeMap<String, i64>,
    now_cut_ms: i64,
) {
    let min_keep = now_cut_ms - 24 * 60 * 60 * 1000;
    for (k, ts) in incoming {
        let cur = map.entry(k).or_insert(ts);
        if ts > *cur {
            *cur = ts;
        }
    }
    map.retain(|_, ts| *ts >= min_keep);
}

fn merge_host_dpkg_hourly(
    map: &mut BTreeMap<String, Vec<String>>,
    incoming: BTreeMap<String, Vec<String>>,
) {
    for (k, pkgs) in incoming {
        let list = map.entry(k).or_default();
        for p in pkgs {
            if !list.contains(&p) {
                list.push(p);
            }
        }
    }
    if map.len() > 1000 {
        let keys_drop: Vec<String> = map.keys().take(map.len() - 1000).cloned().collect();
        for k in keys_drop {
            map.remove(&k);
        }
    }
}

fn merge_lane_daily_stats(
    map: &mut BTreeMap<String, LaneDailyStat>,
    alerts_by_lane: &BTreeMap<String, BTreeMap<String, usize>>,
    groups_by_lane: &BTreeMap<String, BTreeMap<String, usize>>,
    noise_filtered: &BTreeMap<String, usize>,
    auto_passed_by_day: &BTreeMap<String, usize>,
    llm_evaluated_by_day: &BTreeMap<String, usize>,
) {
    for (day, lanes) in alerts_by_lane {
        let row = map.entry(day.clone()).or_insert_with(|| LaneDailyStat {
            date: day.clone(),
            ..LaneDailyStat::default()
        });
        for (lane, cnt) in lanes {
            *row.alerts_by_lane.entry(lane.clone()).or_insert(0) += *cnt;
        }
    }
    for (day, lanes) in groups_by_lane {
        let row = map.entry(day.clone()).or_insert_with(|| LaneDailyStat {
            date: day.clone(),
            ..LaneDailyStat::default()
        });
        for (lane, cnt) in lanes {
            *row.groups_by_lane.entry(lane.clone()).or_insert(0) += *cnt;
        }
    }
    for (day, cnt) in noise_filtered {
        let row = map.entry(day.clone()).or_insert_with(|| LaneDailyStat {
            date: day.clone(),
            ..LaneDailyStat::default()
        });
        row.noise_filtered_alerts += *cnt;
    }
    for (day, cnt) in auto_passed_by_day {
        let row = map.entry(day.clone()).or_insert_with(|| LaneDailyStat {
            date: day.clone(),
            ..LaneDailyStat::default()
        });
        row.auto_passed_groups += *cnt;
    }
    for (day, cnt) in llm_evaluated_by_day {
        let row = map.entry(day.clone()).or_insert_with(|| LaneDailyStat {
            date: day.clone(),
            ..LaneDailyStat::default()
        });
        row.llm_evaluated_groups += *cnt;
    }
    while map.len() > MAX_LANE_DAILY_DAYS {
        if let Some(oldest) = map.keys().next().cloned() {
            map.remove(&oldest);
        } else {
            break;
        }
    }
}

pub fn resolve_dynamic_diptera_url(raw: &str, request_host: Option<&str>) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let host = request_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1");
    if trimmed.starts_with(':') {
        return format!("http://{host}{trimmed}");
    }
    if trimmed.contains("{host}") {
        return trimmed.replace("{host}", host);
    }
    trimmed.to_owned()
}

fn apply_verdict_to_groups(
    groups: &mut [TriageGroup],
    id_set: &HashSet<String>,
    normalized_verdict: &str,
) -> usize {
    let mut updated = 0usize;
    for grp in groups.iter_mut() {
        if id_set.contains(&grp.group_id) {
            grp.verdict = normalized_verdict.to_owned();
            grp.unanalyzed = false;
            updated += 1;
        }
    }
    updated
}

pub fn validate_http_url_optional(
    raw: &str,
    field_name: &str,
    allow_port_shorthand: bool,
) -> Result<String, AppError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if allow_port_shorthand
        && let Some(port_part) = trimmed.strip_prefix(':')
        && port_part.parse::<u16>().is_ok_and(|p| p > 0)
    {
        return Ok(trimmed.to_owned());
    }
    let sample = if allow_port_shorthand && trimmed.contains("{host}") {
        trimmed.replace("{host}", "placeholder.invalid")
    } else {
        trimmed.to_owned()
    };
    let parsed = url::Url::parse(&sample).map_err(|_| {
        AppError::bad_request(format!(
            "{field_name} harus berupa URL http:// atau https:// yang valid."
        ))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(AppError::bad_request(format!(
            "{field_name} harus berupa URL http:// atau https:// yang valid."
        )));
    }
    Ok(trimmed.to_owned())
}

fn same_url_origin(a: &str, b: &str) -> bool {
    let Ok(ua) = url::Url::parse(a.trim()) else {
        return false;
    };
    let Ok(ub) = url::Url::parse(b.trim()) else {
        return false;
    };
    let Some(ha) = ua.host_str() else {
        return false;
    };
    let Some(hb) = ub.host_str() else {
        return false;
    };
    ua.scheme().eq_ignore_ascii_case(ub.scheme())
        && ha.eq_ignore_ascii_case(hb)
        && ua.port_or_known_default() == ub.port_or_known_default()
}

fn same_pg_endpoint(h1: &str, p1: u16, h2: &str, p2: u16) -> bool {
    h1.trim().eq_ignore_ascii_case(h2.trim()) && p1 == p2
}
