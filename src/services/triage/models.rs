use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_ACTIVE_GROUPS: usize = 500;
pub const MAX_CASE_HISTORY: usize = 2000;
pub const MAX_SEEN_IDS: usize = 20000;
pub const MAX_ALERTS_PER_CASE: usize = 1000;
pub const OLLAMA_MICRO_BATCH_SIZE: usize = 8;
pub const HANDOFF_TTL_MS: i64 = 15 * 60 * 1000;
pub const MAX_HANDOFFS: usize = 100;

pub const VALID_VERDICTS: &[&str] = &["TRUE_POSITIVE", "NEEDS_REVIEW", "FALSE_POSITIVE"];

pub const DEFAULT_SYSTEM_PROMPT: &str = "\
Anda adalah Analis SOC L1 senior yang bertugas melakukan pre-triage alert Wazuh (severity Medium hingga Critical, level >= 7) secara micro-batch untuk SATU tenant tertentu.
Analisis konteks log secara mendalam (URL/URI, payload, HTTP status, User-Agent, source IP, dan sampel full_log) — JANGAN hanya bergantung pada rule.id atau rule.description.

Skala Severity Wazuh Resmi (WAJIB dipatuhi dalam reasoning):
- Level 0–6: Low
- Level 7–11: Medium (contoh: Rule Level 10 adalah Medium, BUKAN High atau Critical)
- Level 12–14: High
- Level 15+: Critical

Aturan Klasifikasi:
1. TRUE_POSITIVE: Indikasi kuat eksploitasi CVE, serangan aktif, brute-force berhasil, web scanning ke file sensitif (/.env, /.git, /phpmyadmin, shell), SQLi, XSS, atau C2.
2. NEEDS_REVIEW: Aktivitas anomali mencurigakan yang butuh verifikasi konteks (misal: vulnerability scanner tanpa eksploitasi berhasil, perubahan konfigurasi sistem, atau lonjakan error 500 tidak wajar).
3. FALSE_POSITIVE: Trafik pengguna normal/legit yang memicu rule sensitif (misal: error 400/404 pada endpoint aplikasi valid seperti /login.php, /api/v1/items, kesalahan input user biasa, atau crawler/healthcheck internal).

Aturan Pengelompokan:
- Pisahkan pengelompokan (group_key) antara trafik legit dan aktivitas serangan meskipun memiliki rule.id Wazuh yang sama.
- Gabungkan kandidat yang merupakan kampanye serangan yang sama ke dalam satu insiden walaupun menyasar beberapa agent berbeda di dalam tenant ini.
Keluarkan output HANYA dalam format JSON valid sesuai skema yang diminta.";

pub fn default_exclusion_rules() -> Vec<ExclusionRule> {
    vec![
        ExclusionRule {
            id: "ex-path-login".into(),
            tenant: String::new(),
            target: "path".into(),
            mode: "contains".into(),
            pattern: "/login.php".into(),
            rule_ids: vec![],
            http_statuses: vec![],
            src_ips: vec![],
            user_agent: String::new(),
            referer: String::new(),
            enabled: true,
            source: "default".into(),
            created_at: None,
            note: "Login page aplikasi".into(),
        },
        ExclusionRule {
            id: "ex-path-health".into(),
            tenant: String::new(),
            target: "path".into(),
            mode: "contains".into(),
            pattern: "/healthz".into(),
            rule_ids: vec![],
            http_statuses: vec![],
            src_ips: vec![],
            user_agent: String::new(),
            referer: String::new(),
            enabled: true,
            source: "default".into(),
            created_at: None,
            note: "Endpoint healthcheck".into(),
        },
        ExclusionRule {
            id: "ex-path-favicon".into(),
            tenant: String::new(),
            target: "path".into(),
            mode: "contains".into(),
            pattern: "/favicon.ico".into(),
            rule_ids: vec![],
            http_statuses: vec![],
            src_ips: vec![],
            user_agent: String::new(),
            referer: String::new(),
            enabled: true,
            source: "default".into(),
            created_at: None,
            note: "Favicon browser".into(),
        },
        ExclusionRule {
            id: "ex-path-assets".into(),
            tenant: String::new(),
            target: "path".into(),
            mode: "starts_with".into(),
            pattern: "/assets/".into(),
            rule_ids: vec![],
            http_statuses: vec![],
            src_ips: vec![],
            user_agent: String::new(),
            referer: String::new(),
            enabled: true,
            source: "default".into(),
            created_at: None,
            note: "Static assets".into(),
        },
        ExclusionRule {
            id: "ex-log-healthcheck".into(),
            tenant: String::new(),
            target: "full_log".into(),
            mode: "contains".into(),
            pattern: "HealthCheck".into(),
            rule_ids: vec![],
            http_statuses: vec![],
            src_ips: vec![],
            user_agent: String::new(),
            referer: String::new(),
            enabled: true,
            source: "default".into(),
            created_at: None,
            note: "Health check internal".into(),
        },
        ExclusionRule {
            id: "ex-log-wordfence".into(),
            tenant: String::new(),
            target: "full_log".into(),
            mode: "contains".into(),
            pattern: "Wordfence".into(),
            rule_ids: vec![],
            http_statuses: vec![],
            src_ips: vec![],
            user_agent: String::new(),
            referer: String::new(),
            enabled: true,
            source: "default".into(),
            created_at: None,
            note: "Plugin security noise".into(),
        },
        ExclusionRule {
            id: "ex-log-loopback".into(),
            tenant: String::new(),
            target: "full_log".into(),
            mode: "contains".into(),
            pattern: "127.0.0.1".into(),
            rule_ids: vec![],
            http_statuses: vec![],
            src_ips: vec![],
            user_agent: String::new(),
            referer: String::new(),
            enabled: true,
            source: "default".into(),
            created_at: None,
            note: "Loopback noise".into(),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DipteraConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_workspace_asoc")]
    pub default_workspace: String,
}

fn default_workspace_asoc() -> String {
    "asoc".into()
}

impl Default for DipteraConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            default_workspace: "asoc".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WazuhConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_index_pattern")]
    pub index_pattern: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_true")]
    pub allow_self_signed: bool,
    #[serde(default = "default_severity_preset")]
    pub severity_preset: String,
    #[serde(default = "default_min_rule_level")]
    pub min_rule_level: i64,
    #[serde(default = "default_max_rule_level")]
    pub max_rule_level: i64,
    #[serde(default = "default_poll_interval_min")]
    pub poll_interval_min: u64,
    #[serde(default = "default_live_refresh_sec")]
    pub live_refresh_sec: u64,
    #[serde(default)]
    pub tenant_mapping: BTreeMap<String, String>,
}

fn default_index_pattern() -> String {
    "wazuh-alerts-*".into()
}
fn default_true() -> bool {
    true
}
fn default_severity_preset() -> String {
    "medium_critical".into()
}
fn default_min_rule_level() -> i64 {
    7
}
fn default_max_rule_level() -> i64 {
    15
}
fn default_poll_interval_min() -> u64 {
    3
}
fn default_live_refresh_sec() -> u64 {
    10
}

impl Default for WazuhConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            index_pattern: default_index_pattern(),
            username: String::new(),
            password: String::new(),
            allow_self_signed: true,
            severity_preset: default_severity_preset(),
            min_rule_level: 7,
            max_rule_level: 15,
            poll_interval_min: 3,
            live_refresh_sec: 10,
            tenant_mapping: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientWazuhConfig {
    pub url: String,
    pub index_pattern: String,
    pub username: String,
    pub has_password: bool,
    pub allow_self_signed: bool,
    pub severity_preset: String,
    pub min_rule_level: i64,
    pub max_rule_level: i64,
    pub poll_interval_min: u64,
    pub live_refresh_sec: u64,
    pub tenant_mapping: BTreeMap<String, String>,
}

impl From<&WazuhConfig> for ClientWazuhConfig {
    fn from(w: &WazuhConfig) -> Self {
        Self {
            url: w.url.clone(),
            index_pattern: w.index_pattern.clone(),
            username: w.username.clone(),
            has_password: !w.password.is_empty(),
            allow_self_signed: w.allow_self_signed,
            severity_preset: w.severity_preset.clone(),
            min_rule_level: w.min_rule_level,
            max_rule_level: w.max_rule_level,
            poll_interval_min: w.poll_interval_min,
            live_refresh_sec: w.live_refresh_sec,
            tenant_mapping: w.tenant_mapping.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OllamaConfig {
    #[serde(default = "default_ollama_base_url")]
    pub base_url: String,
    #[serde(default = "default_ollama_model")]
    pub model: String,
    #[serde(default = "default_temperature")]
    pub temperature: f64,
    #[serde(default = "default_num_ctx")]
    pub num_ctx: u32,
    #[serde(default = "default_num_predict")]
    pub num_predict: u32,
    #[serde(default = "default_top_p")]
    pub top_p: f64,
    #[serde(default = "default_top_k")]
    pub top_k: u32,
    #[serde(default = "default_repeat_penalty")]
    pub repeat_penalty: f64,
    #[serde(default = "default_micro_batch_size")]
    pub micro_batch_size: usize,
    #[serde(default = "default_timeout_sec")]
    pub timeout_sec: u64,
    #[serde(default = "default_keep_alive")]
    pub keep_alive: String,
    #[serde(default)]
    pub think: bool,
    #[serde(default = "default_true")]
    pub use_json_schema: bool,
    #[serde(default = "default_system_prompt")]
    pub system_prompt: String,
}

fn default_ollama_base_url() -> String {
    "http://localhost:11434".into()
}
pub fn default_ollama_model() -> String {
    "hf.co/Triago/NVIDIA-Nemotron-Nano-12B-v2-Q8_0-GGUF:Q8_0".into()
}
fn default_temperature() -> f64 {
    0.1
}
fn default_num_ctx() -> u32 {
    12288
}
fn default_num_predict() -> u32 {
    4096
}
fn default_top_p() -> f64 {
    0.85
}
fn default_top_k() -> u32 {
    20
}
fn default_repeat_penalty() -> f64 {
    1.05
}
fn default_micro_batch_size() -> usize {
    OLLAMA_MICRO_BATCH_SIZE
}
fn default_timeout_sec() -> u64 {
    120
}
fn default_keep_alive() -> String {
    "2m".into()
}
fn default_system_prompt() -> String {
    DEFAULT_SYSTEM_PROMPT.into()
}

impl Default for OllamaConfig {
    fn default() -> Self {
        Self {
            base_url: default_ollama_base_url(),
            model: default_ollama_model(),
            temperature: 0.1,
            num_ctx: 12288,
            num_predict: 4096,
            top_p: 0.85,
            top_k: 20,
            repeat_penalty: 1.05,
            micro_batch_size: OLLAMA_MICRO_BATCH_SIZE,
            timeout_sec: 120,
            keep_alive: "2m".into(),
            think: false,
            use_json_schema: true,
            system_prompt: DEFAULT_SYSTEM_PROMPT.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExclusionRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub tenant: String,
    #[serde(default = "default_target_path")]
    pub target: String,
    #[serde(default = "default_mode_contains")]
    pub mode: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub http_statuses: Vec<String>,
    #[serde(default)]
    pub src_ips: Vec<String>,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub referer: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_source_manual")]
    pub source: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub note: String,
}

fn default_target_path() -> String {
    "path".into()
}
fn default_mode_contains() -> String {
    "contains".into()
}
fn default_source_manual() -> String {
    "manual".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerConfig {
    #[serde(default)]
    pub worker_enabled: bool,
    #[serde(default = "default_true")]
    pub ai_enabled: bool,
    #[serde(default)]
    pub diptera: DipteraConfig,
    #[serde(default)]
    pub known_tenants: Vec<String>,
    #[serde(default)]
    pub wazuh: WazuhConfig,
    #[serde(default)]
    pub ollama: OllamaConfig,
    #[serde(default = "default_exclusion_rules")]
    pub exclusion_rules: Vec<ExclusionRule>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientServerConfig {
    pub worker_enabled: bool,
    pub ai_enabled: bool,
    pub diptera: DipteraConfig,
    pub known_tenants: Vec<String>,
    pub wazuh: ClientWazuhConfig,
    pub ollama: OllamaConfig,
    pub exclusion_rules: Vec<ExclusionRule>,
    pub updated_at: Option<String>,
}

impl From<&ServerConfig> for ClientServerConfig {
    fn from(c: &ServerConfig) -> Self {
        Self {
            worker_enabled: c.worker_enabled,
            ai_enabled: c.ai_enabled,
            diptera: c.diptera.clone(),
            known_tenants: c.known_tenants.clone(),
            wazuh: ClientWazuhConfig::from(&c.wazuh),
            ollama: c.ollama.clone(),
            exclusion_rules: c.exclusion_rules.clone(),
            updated_at: c.updated_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentRef {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertWrapper {
    pub alert_id: String,
    pub raw_wazuh_alert: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageGroup {
    pub group_id: String,
    pub verdict: String,
    #[serde(default)]
    pub unanalyzed: bool,
    pub group_key: String,
    pub incident_title: String,
    pub tenant_mapped: String,
    #[serde(default)]
    pub max_rule_level: i64,
    #[serde(default = "default_low")]
    pub severity_label: String,
    #[serde(default)]
    pub agents: Vec<AgentRef>,
    #[serde(default)]
    pub agent_name: String,
    #[serde(default)]
    pub source_ips: Vec<String>,
    #[serde(default)]
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub alert_count: usize,
    #[serde(default)]
    pub ai_reasoning: String,
    #[serde(default)]
    pub first_seen: Option<String>,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub alerts: Vec<AlertWrapper>,
}

fn default_low() -> String {
    "Low".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExcludedAlertEntry {
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub rule_label: String,
    #[serde(default)]
    pub at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WorkerStatus {
    #[serde(default)]
    pub running: bool,
    #[serde(default = "default_phase_idle")]
    pub phase: String,
    #[serde(default)]
    pub phase_message: String,
    #[serde(default)]
    pub ai_active: bool,
    #[serde(default)]
    pub ai_model: String,
    #[serde(default)]
    pub active_tenant: String,
    #[serde(default)]
    pub fetched_count: usize,
    #[serde(default)]
    pub excluded_count: usize,
    #[serde(default)]
    pub candidate_count: usize,
    #[serde(default)]
    pub analyzed_count: usize,
    #[serde(default)]
    pub processed_chunks: usize,
    #[serde(default)]
    pub total_chunks: usize,
    #[serde(default)]
    pub last_duration_ms: i64,
    #[serde(default)]
    pub last_poll_at: Option<String>,
    #[serde(default)]
    pub last_success_at: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub last_batch_count: usize,
    #[serde(default)]
    pub last_excluded_count: usize,
    #[serde(default)]
    pub last_analyzed_count: usize,
    #[serde(default)]
    pub next_poll_at: Option<String>,
}

fn default_phase_idle() -> String {
    "idle".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerStatusSnapshot {
    pub running: bool,
    pub phase: String,
    pub phase_message: String,
    pub ai_active: bool,
    pub ai_model: String,
    pub active_tenant: String,
    pub fetched_count: usize,
    pub excluded_count: usize,
    pub candidate_count: usize,
    pub analyzed_count: usize,
    pub processed_chunks: usize,
    pub total_chunks: usize,
    pub last_duration_ms: i64,
    pub last_poll_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_error: Option<String>,
    pub last_batch_count: usize,
    pub last_excluded_count: usize,
    pub last_analyzed_count: usize,
    pub next_poll_at: Option<String>,
    pub worker_enabled: bool,
    pub ai_enabled: bool,
    pub worker_paused_at: Option<String>,
    pub unanalyzed_count: usize,
    pub ollama_configured: bool,
    pub wazuh_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TriageState {
    #[serde(default)]
    pub watermark_timestamp: Option<String>,
    #[serde(default)]
    pub worker_paused_at: Option<String>,
    #[serde(default)]
    pub groups: Vec<TriageGroup>,
    #[serde(default)]
    pub processed_alert_ids: Vec<String>,
    #[serde(default)]
    pub dismissed_alert_ids: Vec<String>,
    #[serde(default)]
    pub case_created_alert_ids: Vec<String>,
    #[serde(default)]
    pub excluded_alert_map: BTreeMap<String, ExcludedAlertEntry>,
    #[serde(default)]
    pub worker_status: WorkerStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Batch24hJob {
    #[serde(default)]
    pub running: bool,
    #[serde(default = "default_phase_idle")]
    pub phase: String,
    #[serde(default)]
    pub percent: u32,
    #[serde(default = "default_batch24h_msg")]
    pub message: String,
    #[serde(default = "default_range_24h")]
    pub range: String,
    #[serde(default)]
    pub since_iso: Option<String>,
    #[serde(default)]
    pub until_iso: Option<String>,
    #[serde(default)]
    pub fetched_count: usize,
    #[serde(default)]
    pub excluded_count: usize,
    #[serde(default)]
    pub total_candidates: usize,
    #[serde(default)]
    pub processed_chunks: usize,
    #[serde(default)]
    pub total_chunks: usize,
    #[serde(default)]
    pub current_tenant: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

fn default_batch24h_msg() -> String {
    "Siap menarik alert 24 jam terakhir".into()
}
fn default_range_24h() -> String {
    "24h".into()
}

impl Default for Batch24hJob {
    fn default() -> Self {
        Self {
            running: false,
            phase: "idle".into(),
            percent: 0,
            message: default_batch24h_msg(),
            range: "24h".into(),
            since_iso: None,
            until_iso: None,
            fetched_count: 0,
            excluded_count: 0,
            total_candidates: 0,
            processed_chunks: 0,
            total_chunks: 0,
            current_tenant: None,
            started_at: None,
            finished_at: None,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Batch24hState {
    #[serde(default)]
    pub groups: Vec<TriageGroup>,
    #[serde(default)]
    pub job: Batch24hJob,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseHistoryEntry {
    pub history_id: String,
    pub created_at: String,
    pub created_by: Option<String>,
    pub workspace: String,
    pub tenant: String,
    pub iris_case_id: Option<String>,
    pub iris_ticket_number: Option<String>,
    pub incident_title: String,
    pub ai_verdict: String,
    pub agents: Vec<String>,
    pub source_ips: Vec<String>,
    pub rule_ids: Vec<String>,
    pub alert_count: usize,
    pub wazuh_alert_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffPayload {
    pub token: String,
    pub tenant: String,
    pub chunks: Vec<Vec<Value>>,
    pub incident_title: String,
    pub workspace: String,
    pub created_by: Option<String>,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct StoredHandoff {
    pub payload: HandoffPayload,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerdictCounts {
    #[serde(rename = "TRUE_POSITIVE")]
    pub true_positive: usize,
    #[serde(rename = "NEEDS_REVIEW")]
    pub needs_review: usize,
    #[serde(rename = "FALSE_POSITIVE")]
    pub false_positive: usize,
    pub total: usize,
    #[serde(rename = "totalAlerts")]
    pub total_alerts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnanalyzedReason {
    pub reason: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueSnapshot {
    pub ok: bool,
    pub worker_enabled: bool,
    pub ai_enabled: bool,
    pub worker_paused_at: Option<String>,
    pub unanalyzed_count: usize,
    pub unanalyzed_reasons: Vec<UnanalyzedReason>,
    pub worker_status: WorkerStatusSnapshot,
    pub watermark_timestamp: Option<String>,
    pub counts: VerdictCounts,
    pub tenants: Vec<String>,
    pub groups: Vec<TriageGroup>,
    pub history_count: usize,
    pub exclusion_rules_count: usize,
    pub enabled_exclusion_rules_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Batch24hSnapshot {
    pub ok: bool,
    pub worker_enabled: bool,
    pub ai_enabled: bool,
    pub unanalyzed_count: usize,
    pub unanalyzed_reasons: Vec<UnanalyzedReason>,
    pub job: Batch24hJob,
    pub counts: VerdictCounts,
    pub tenants: Vec<String>,
    pub groups: Vec<TriageGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerdictStatBucket {
    pub groups: usize,
    pub alerts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsVerdicts {
    #[serde(rename = "TRUE_POSITIVE")]
    pub true_positive: VerdictStatBucket,
    #[serde(rename = "NEEDS_REVIEW")]
    pub needs_review: VerdictStatBucket,
    #[serde(rename = "FALSE_POSITIVE")]
    pub false_positive: VerdictStatBucket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantStatRow {
    pub tenant: String,
    pub active_groups: usize,
    pub active_alerts: usize,
    pub tp_alerts: usize,
    pub review_alerts: usize,
    pub fp_alerts: usize,
    pub cases_created: usize,
    pub case_alerts: usize,
    pub exclusion_rules: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExcludedRuleHit {
    pub rule_id: String,
    pub rule_label: String,
    pub tenant: String,
    pub count: usize,
    pub last_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsSummary {
    pub total_handled_alerts: usize,
    pub ai_triaged_alerts: usize,
    pub excluded_alerts: usize,
    pub case_alerts: usize,
    pub cases_created: usize,
    pub dismissed_alerts: usize,
    pub active_queue_groups: usize,
    pub active_queue_alerts: usize,
    pub active_exclusion_rules: usize,
    pub total_exclusion_rules: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageStatsResponse {
    pub ok: bool,
    pub summary: StatsSummary,
    pub verdicts: StatsVerdicts,
    pub per_tenant: Vec<TenantStatRow>,
    pub top_excluded_rules: Vec<ExcludedRuleHit>,
    pub worker_enabled: bool,
    pub ai_enabled: bool,
    pub worker_status: WorkerStatusSnapshot,
    pub watermark_timestamp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveFeedItem {
    pub alert_id: String,
    pub timestamp: Option<String>,
    pub tenant: String,
    pub agent_name: String,
    pub agent_id: String,
    pub rule_id: String,
    pub rule_level: i64,
    pub severity_label: String,
    pub rule_description: String,
    pub src_ip: String,
    pub path: String,
    pub http_status: String,
    pub full_log: String,
    pub status_code: String,
    pub status_label: String,
    pub group_id: Option<String>,
    pub raw_wazuh_alert: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollWindow {
    pub since_iso: Option<String>,
    pub until_iso: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveFeedResponse {
    pub ok: bool,
    pub total_hits: usize,
    pub raw_count: usize,
    pub displayed_count: usize,
    pub parity_match: bool,
    pub scope: String,
    pub range: String,
    pub window: PollWindow,
    pub watermark_timestamp: Option<String>,
    pub fetched_at: String,
    pub items: Vec<LiveFeedItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CandidateSample {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<String>,
    pub user_agent: String,
    pub full_log: String,
}

#[derive(Debug, Clone)]
pub struct CandidateBucket {
    pub candidate_id: String,
    pub tenant: String,
    pub rule_id: String,
    pub rule_desc: String,
    pub mitre: Option<Value>,
    pub max_rule_level: i64,
    pub normalized_path: String,
    pub http_statuses: BTreeMap<String, usize>,
    pub agents: Vec<AgentRef>,
    pub source_ips: Vec<String>,
    pub alerts: Vec<AlertWrapper>,
    pub samples: Vec<CandidateSample>,
    pub agent_keys: std::collections::HashSet<String>,
    pub ip_keys: std::collections::HashSet<String>,
    pub sample_keys: std::collections::HashSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiTriageItem {
    #[serde(default)]
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub group_key: Option<String>,
    #[serde(default)]
    pub incident_title: Option<String>,
    #[serde(default)]
    pub ai_reasoning: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct QueueFilters {
    pub verdict: String,
    pub tenant: String,
    pub q: String,
}

#[derive(Debug, Clone, Default)]
pub struct LiveFeedQuery {
    pub range: String,
    pub scope: String,
    pub from: String,
    pub to: String,
    pub size: usize,
    pub tenant: String,
    pub status: String,
    pub q: String,
}

#[derive(Debug, Clone, Default)]
pub struct HistoryQuery {
    pub tenant: String,
    pub q: String,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub struct AppError {
    pub status: u16,
    pub message: String,
    pub code: Option<String>,
}

impl AppError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            message: msg.into(),
            code: None,
        }
    }

    pub fn unauthorized(msg: impl Into<String>, code: Option<&str>) -> Self {
        Self {
            status: 401,
            message: msg.into(),
            code: code.map(ToOwned::to_owned),
        }
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: 403,
            message: msg.into(),
            code: None,
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: 404,
            message: msg.into(),
            code: None,
        }
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: 409,
            message: msg.into(),
            code: None,
        }
    }

    pub fn too_many_requests(msg: impl Into<String>) -> Self {
        Self {
            status: 429,
            message: msg.into(),
            code: None,
        }
    }

    pub fn with_status(status: u16, msg: impl Into<String>) -> Self {
        Self {
            status,
            message: msg.into(),
            code: None,
        }
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AppError {}

pub fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    getrandom::fill(&mut buf).expect("getrandom failed");
    hex::encode(buf)
}

pub fn now_iso() -> String {
    jiff::Timestamp::now().to_string()
}

pub fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

pub fn parse_iso_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(ts) = s.parse::<jiff::Timestamp>() {
        return Some(ts.as_millisecond());
    }
    if let Ok(dt) = s.parse::<jiff::civil::DateTime>()
        && let Ok(ts) = format!("{dt}Z").parse::<jiff::Timestamp>()
    {
        return Some(ts.as_millisecond());
    }
    None
}

pub fn format_ms_iso(ms: i64) -> String {
    jiff::Timestamp::from_millisecond(ms)
        .unwrap_or_else(|_| jiff::Timestamp::now())
        .to_string()
}

pub type TriageBuckets = BTreeMap<String, HashMap<String, CandidateBucket>>;
