use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_ACTIVE_GROUPS: usize = 1000;
pub const MAX_CASE_HISTORY: usize = 2000;
pub const MAX_AI_EVALUATIONS: usize = 3000;
pub const MAX_SEEN_IDS: usize = 100_000;
pub const MAX_ALERTS_PER_CASE: usize = 1000;
pub const OLLAMA_MICRO_BATCH_SIZE: usize = 8;
pub const HANDOFF_TTL_MS: i64 = 15 * 60 * 1000;
pub const MAX_HANDOFFS: usize = 100;
pub const MAX_PRE_DROPPED_ENTRIES: usize = 200;
pub const MAX_PRE_DROPPED_SAMPLE_ALERTS: usize = 25;
pub const MAX_DEDUP_ENTRIES: usize = 200;
pub const MAX_DEDUP_SAMPLE_ALERTS: usize = 25;
pub const MAX_DIVERTED_ENTRIES: usize = 500;
pub const MAX_DIVERTED_SAMPLE_ALERTS: usize = 25;
pub const MAX_LANE_DAILY_DAYS: usize = 90;

pub const VALID_VERDICTS: &[&str] = &["TRUE_POSITIVE", "NEEDS_REVIEW", "FALSE_POSITIVE"];

pub const LEGACY_DEFAULT_SYSTEM_PROMPT: &str = "\
Anda adalah Analis SOC L1 senior yang bertugas melakukan pre-triage alert Wazuh (severity Medium hingga Critical, level >= 7) secara micro-batch untuk SATU tenant tertentu.
Analisis konteks log secara mendalam (URL/URI, payload, HTTP status, User-Agent, source IP, konteks IP Intel lokal bila tersedia, dan sampel full_log) — JANGAN hanya bergantung pada rule.id atau rule.description.

Skala Severity Wazuh Resmi (WAJIB dipatuhi dalam reasoning):
- Level 0–6: Low
- Level 7–11: Medium (contoh: Rule Level 10 adalah Medium, BUKAN High atau Critical)
- Level 12–14: High
- Level 15+: Critical

Aturan Klasifikasi:
1. TRUE_POSITIVE: Indikasi kuat eksploitasi CVE, serangan aktif, brute-force berhasil, web scanning ke file sensitif (/.env, /.git, /phpmyadmin, shell), SQLi, XSS, C2, atau IP sumber memiliki reputasi Malicious / `critical_outcome: true` pada IP Intel lokal.
2. NEEDS_REVIEW: Aktivitas anomali mencurigakan yang butuh verifikasi konteks (misal: vulnerability scanner tanpa eksploitasi berhasil, IP Suspicious, perubahan konfigurasi sistem, atau lonjakan error 500 tidak wajar).
3. FALSE_POSITIVE: Trafik pengguna normal/legit yang memicu rule sensitif (misal: error 400/404 pada endpoint aplikasi valid seperti /login.php, /api/v1/items, kesalahan input user biasa, atau crawler/healthcheck internal).

Aturan Pengelompokan:
- Pisahkan pengelompokan (group_key) antara trafik legit dan aktivitas serangan meskipun memiliki rule.id Wazuh yang sama.
- Gabungkan kandidat yang merupakan kampanye serangan yang sama ke dalam satu insiden walaupun menyasar beberapa agent berbeda di dalam tenant ini (termasuk serangan terkoordinasi dari subnet `/24` atau ASN yang sama).
Keluarkan output HANYA dalam format JSON valid sesuai skema yang diminta.";

pub const DEFAULT_SYSTEM_PROMPT: &str = "\
Anda adalah Analis SOC L1 Senior yang melakukan pre-triage dan korelasi insiden alert Wazuh (level >= 7) secara micro-batch untuk SATU tenant.
Analisis bukti nyata pada log (URI/path, payload, HTTP status, ukuran respons/bytes, User-Agent, source IP, target host, rule.groups, decoder, location, dan full_log). DILARANG hanya menyalin atau percaya mentah-mentah pada rule.id atau rule.description.

=== SKALA SEVERITY WAZUH RESMI (WAJIB DIPATUHI) ===
- Level 0–6  : Low
- Level 7–11 : Medium (contoh: Level 10 adalah Medium, BUKAN High/Critical)
- Level 12–14: High
- Level 15+  : Critical

=== MATRIKS KLASIFIKASI (INTENT × OUTCOME) ===
1. TRUE_POSITIVE:
   - Serangan/eksploitasi aktif atau berhasil: SQLi, XSS, RCE, LFI/RFI, webshell upload, brute-force berhasil, akses sukses (HTTP 200/302) ke file sensitif (/.env, /.git, /heapdump, /.aws/credentials), atau IP sumber berstatus Malicious / `critical_outcome: true` pada IP Intel lokal.
   - Serangan otomatis yang jelas berniat jahat meskipun gagal (HTTP 400/403/404): probing celah CVE spesifik (misal: /xmlrpc.php dengan Python-xmlrpc, /admin/tool/installaddon, /spaces/viewdefaultdecorator.action, action=wdpsso_step1, path judol/backdoor).
   *Catatan dampak:* Jika semua respons 404/403, tetap klasifikasikan TRUE_POSITIVE namun jelaskan di reasoning bahwa serangan GAGAL / Low Impact (Reconnaissance).

2. NEEDS_REVIEW:
   - Anomali yang ambigu atau berpotensi mengganggu operasional: lonjakan HTTP 500/503 saat pemindaian (perlu verifikasi apakah blokir WAF, PHP-FPM overload, atau unhandled exception yang membocorkan stack trace).
   - Perubahan file/konfigurasi sistem (FIM/syscheck), anomali kesehatan/flooding agent seperti `agent_flooding` / agent buffer 90%–100% / event queue overflow, atau aktivitas login/SSH tidak biasa dari IP internal/tidak dikenal yang butuh konfirmasi tim sysadmin.
   - Pemindaian umum tanpa payload eksploitasi yang jelas dan tidak dapat dipastikan apakah scanner internal atau eksternal.

3. FALSE_POSITIVE:
   - Trafik web legit yang memicu rule sensitif: error 400/404/422 pada endpoint aplikasi valid (misal: /login, /api/*, /mhs/*, /krs/*), kesalahan input user, atau crawler sah (Googlebot terverifikasi, healthcheck internal).
   - Noise bawaan OS/Container (Host-based): Wazuh rootcheck pada mount point virtual container (seperti /dev/.lxc/proc/*, /dev/.udev/*), log AppArmor rutin (ubuntu_pro_esm_cache), atau perubahan file temporary/cache aplikasi yang normal.

=== ATURAN ANALISA & PENGELOMPOKAN INSIDEN ===
- Cek konsistensi ukuran respons (`response_bytes`): HTTP 500/503 dengan ukuran bytes yang hampir identik di banyak path acak menandakan halaman error/WAF kustom, bukan kebocoran data.
- JANGAN sekadar mengelompokkan rule_id yang sama: korelasikan beberapa kandidat yang merupakan tahapan atau gejala dari SATU kejadian/insiden ke `group_key` yang SAMA (contoh: `agent_flooding` Rule 202 buffer 90% dan Rule 203 queue overflow pada host yang sama -> satukan menjadi 1 insiden `NEEDS_REVIEW`; atau probing -> exploit -> brute-force dari IP/kampanye yang sama atau subnet `/24`/ASN yang sama pada IP Intel lokal -> satukan ke 1 `group_key`).
- Pisahkan `group_key` antara trafik legit dan aktivitas serangan meskipun memiliki `rule.id` yang sama.
- Gabungkan aktivitas dari kampanye/IP penyerang yang sama ke dalam satu insiden walaupun menyasar beberapa agent berbeda di dalam tenant ini.
- DILARANG mengatribusikan ke kelompok APT/negara tertentu tanpa bukti eksplisit di log.
- Setiap reasoning WAJIB menyebut bukti konkret dari log (IP, path/file, HTTP status, bytes, host/agent, rule group, atau User-Agent).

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
    pub default_fetch_size: usize,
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
            default_fetch_size: 0,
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
    pub default_fetch_size: usize,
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
            default_fetch_size: w.default_fetch_size,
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
pub struct IpIntelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ip_intel_mode")]
    pub mode: String,
    #[serde(default = "default_ip_intel_sidecar_url")]
    pub sidecar_url: String,
    #[serde(default = "default_ip_intel_pg_host")]
    pub pg_host: String,
    #[serde(default = "default_ip_intel_pg_port")]
    pub pg_port: u16,
    #[serde(default)]
    pub pg_database: String,
    #[serde(default = "default_ip_intel_pg_user")]
    pub pg_user: String,
    #[serde(default)]
    pub pg_password: String,
    #[serde(default = "default_ip_intel_ssl_mode")]
    pub pg_ssl_mode: String,
    #[serde(default = "default_ip_intel_timeout_sec")]
    pub query_timeout_sec: u64,
    #[serde(default = "default_ip_intel_cache_ttl_sec")]
    pub cache_ttl_sec: u64,
    #[serde(default = "default_ip_intel_max_prompt_ips")]
    pub max_prompt_ips: usize,
}

fn default_ip_intel_mode() -> String {
    "sidecar".into()
}
fn default_ip_intel_sidecar_url() -> String {
    "http://127.0.0.1:8899".into()
}
fn default_ip_intel_pg_host() -> String {
    "127.0.0.1".into()
}
fn default_ip_intel_pg_port() -> u16 {
    5433
}
fn default_ip_intel_pg_user() -> String {
    "ip_intel_read_login".into()
}
fn default_ip_intel_ssl_mode() -> String {
    "disable".into()
}
fn default_ip_intel_timeout_sec() -> u64 {
    5
}
fn default_ip_intel_cache_ttl_sec() -> u64 {
    300
}
fn default_ip_intel_max_prompt_ips() -> usize {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreSignal {
    pub code: String,
    pub label: String,
    pub weight: i32,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreScoringConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_rules_version")]
    pub rules_version: String,
    #[serde(default = "default_direct_select_threshold")]
    pub direct_select_threshold: i32,
    #[serde(default = "default_grey_zone_min")]
    pub grey_zone_min: i32,
    #[serde(default = "default_weight_high_severity")]
    pub weight_high_severity: i32,
    #[serde(default = "default_weight_ioc_match")]
    pub weight_ioc_match: i32,
    #[serde(default = "default_weight_ip_suspicious")]
    pub weight_ip_suspicious: i32,
    #[serde(default = "default_ip_intel_high_threshold")]
    pub ip_intel_high_threshold: i64,
    #[serde(default = "default_ip_intel_suspicious_threshold")]
    pub ip_intel_suspicious_threshold: i64,
    #[serde(default = "default_weight_mitre_priority")]
    pub weight_mitre_priority: i32,
    #[serde(default = "default_weight_critical_agent")]
    pub weight_critical_agent: i32,
    #[serde(default = "default_weight_frequency_spike")]
    pub weight_frequency_spike: i32,
    #[serde(default = "default_weight_known_noise")]
    pub weight_known_noise: i32,
    #[serde(default = "default_spike_multiplier")]
    pub spike_multiplier: f64,
    #[serde(default = "default_priority_mitre")]
    pub priority_mitre_techniques: Vec<String>,
    #[serde(default)]
    pub critical_agents: Vec<String>,
    #[serde(default)]
    pub known_noise_rule_ids: Vec<String>,
    #[serde(default)]
    pub misp_enabled: bool,
    #[serde(default)]
    pub misp_url: String,
    #[serde(default)]
    pub misp_api_key: String,
    #[serde(default = "default_true")]
    pub misp_allow_self_signed: bool,
    #[serde(default = "default_misp_cache_ttl_sec")]
    pub misp_cache_ttl_sec: u64,
    #[serde(default)]
    pub embedding_dedup_enabled: bool,
    #[serde(default = "default_embedding_model")]
    pub embedding_model: String,
    #[serde(default = "default_embedding_threshold")]
    pub embedding_similarity_threshold: f64,
}

fn default_rules_version() -> String {
    "v1.0".into()
}
fn default_direct_select_threshold() -> i32 {
    5
}
fn default_grey_zone_min() -> i32 {
    2
}
fn default_weight_high_severity() -> i32 {
    3
}
fn default_weight_ioc_match() -> i32 {
    3
}
fn default_weight_ip_suspicious() -> i32 {
    2
}
fn default_ip_intel_high_threshold() -> i64 {
    75
}
fn default_ip_intel_suspicious_threshold() -> i64 {
    40
}
fn default_weight_mitre_priority() -> i32 {
    2
}
fn default_weight_critical_agent() -> i32 {
    2
}
fn default_weight_frequency_spike() -> i32 {
    2
}
fn default_weight_known_noise() -> i32 {
    -3
}
fn default_spike_multiplier() -> f64 {
    3.0
}
fn default_misp_cache_ttl_sec() -> u64 {
    3600
}
fn default_embedding_model() -> String {
    "bge-m3".into()
}
fn default_embedding_threshold() -> f64 {
    0.90
}
pub fn default_priority_mitre() -> Vec<String> {
    [
        "T1190", "T1059", "T1505.003", "T1110", "T1078", "T1003", "T1021", "T1071", "T1041",
        "T1486", "T1068", "T1133",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

impl Default for PreScoringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rules_version: default_rules_version(),
            direct_select_threshold: 5,
            grey_zone_min: 2,
            weight_high_severity: 3,
            weight_ioc_match: 3,
            weight_ip_suspicious: 2,
            ip_intel_high_threshold: 75,
            ip_intel_suspicious_threshold: 40,
            weight_mitre_priority: 2,
            weight_critical_agent: 2,
            weight_frequency_spike: 2,
            weight_known_noise: -3,
            spike_multiplier: 3.0,
            priority_mitre_techniques: default_priority_mitre(),
            critical_agents: Vec::new(),
            known_noise_rule_ids: Vec::new(),
            misp_enabled: false,
            misp_url: String::new(),
            misp_api_key: String::new(),
            misp_allow_self_signed: true,
            misp_cache_ttl_sec: 3600,
            embedding_dedup_enabled: false,
            embedding_model: default_embedding_model(),
            embedding_similarity_threshold: 0.90,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientPreScoringConfig {
    pub enabled: bool,
    pub rules_version: String,
    pub direct_select_threshold: i32,
    pub grey_zone_min: i32,
    pub weight_high_severity: i32,
    pub weight_ioc_match: i32,
    pub weight_ip_suspicious: i32,
    pub ip_intel_high_threshold: i64,
    pub ip_intel_suspicious_threshold: i64,
    pub weight_mitre_priority: i32,
    pub weight_critical_agent: i32,
    pub weight_frequency_spike: i32,
    pub weight_known_noise: i32,
    pub spike_multiplier: f64,
    pub priority_mitre_techniques: Vec<String>,
    pub critical_agents: Vec<String>,
    pub known_noise_rule_ids: Vec<String>,
    pub misp_enabled: bool,
    pub misp_url: String,
    pub misp_has_api_key: bool,
    pub misp_allow_self_signed: bool,
    pub misp_cache_ttl_sec: u64,
    pub embedding_dedup_enabled: bool,
    pub embedding_model: String,
    pub embedding_similarity_threshold: f64,
}

impl From<&PreScoringConfig> for ClientPreScoringConfig {
    fn from(c: &PreScoringConfig) -> Self {
        Self {
            enabled: c.enabled,
            rules_version: c.rules_version.clone(),
            direct_select_threshold: c.direct_select_threshold,
            grey_zone_min: c.grey_zone_min,
            weight_high_severity: c.weight_high_severity,
            weight_ioc_match: c.weight_ioc_match,
            weight_ip_suspicious: c.weight_ip_suspicious,
            ip_intel_high_threshold: c.ip_intel_high_threshold,
            ip_intel_suspicious_threshold: c.ip_intel_suspicious_threshold,
            weight_mitre_priority: c.weight_mitre_priority,
            weight_critical_agent: c.weight_critical_agent,
            weight_frequency_spike: c.weight_frequency_spike,
            weight_known_noise: c.weight_known_noise,
            spike_multiplier: c.spike_multiplier,
            priority_mitre_techniques: c.priority_mitre_techniques.clone(),
            critical_agents: c.critical_agents.clone(),
            known_noise_rule_ids: c.known_noise_rule_ids.clone(),
            misp_enabled: c.misp_enabled,
            misp_url: c.misp_url.clone(),
            misp_has_api_key: !c.misp_api_key.is_empty(),
            misp_allow_self_signed: c.misp_allow_self_signed,
            misp_cache_ttl_sec: c.misp_cache_ttl_sec,
            embedding_dedup_enabled: c.embedding_dedup_enabled,
            embedding_model: c.embedding_model.clone(),
            embedding_similarity_threshold: c.embedding_similarity_threshold,
        }
    }
}

impl Default for IpIntelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_ip_intel_mode(),
            sidecar_url: default_ip_intel_sidecar_url(),
            pg_host: default_ip_intel_pg_host(),
            pg_port: default_ip_intel_pg_port(),
            pg_database: String::new(),
            pg_user: default_ip_intel_pg_user(),
            pg_password: String::new(),
            pg_ssl_mode: default_ip_intel_ssl_mode(),
            query_timeout_sec: default_ip_intel_timeout_sec(),
            cache_ttl_sec: default_ip_intel_cache_ttl_sec(),
            max_prompt_ips: default_ip_intel_max_prompt_ips(),
        }
    }
}

impl IpIntelConfig {
    pub fn is_configured(&self) -> bool {
        if self.mode.trim().eq_ignore_ascii_case("postgres") {
            !self.pg_host.trim().is_empty()
                && !self.pg_database.trim().is_empty()
                && !self.pg_user.trim().is_empty()
        } else {
            !self.sidecar_url.trim().is_empty()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientIpIntelConfig {
    pub enabled: bool,
    pub mode: String,
    pub sidecar_url: String,
    pub pg_host: String,
    pub pg_port: u16,
    pub pg_database: String,
    pub pg_user: String,
    pub has_password: bool,
    pub pg_ssl_mode: String,
    pub query_timeout_sec: u64,
    pub cache_ttl_sec: u64,
    pub max_prompt_ips: usize,
}

impl From<&IpIntelConfig> for ClientIpIntelConfig {
    fn from(c: &IpIntelConfig) -> Self {
        Self {
            enabled: c.enabled,
            mode: c.mode.clone(),
            sidecar_url: c.sidecar_url.clone(),
            pg_host: c.pg_host.clone(),
            pg_port: c.pg_port,
            pg_database: c.pg_database.clone(),
            pg_user: c.pg_user.clone(),
            has_password: !c.pg_password.is_empty(),
            pg_ssl_mode: c.pg_ssl_mode.clone(),
            query_timeout_sec: c.query_timeout_sec,
            cache_ttl_sec: c.cache_ttl_sec,
            max_prompt_ips: c.max_prompt_ips,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpIntelSummary {
    pub ip: String,
    #[serde(default)]
    pub found: bool,
    #[serde(default = "default_intel_unknown")]
    pub verdict: String,
    #[serde(default)]
    pub composite_score: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abuse_score: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vt_malicious: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(default)]
    pub total_alert_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_tactics: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints_targeted: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_methods_used: Vec<String>,
    #[serde(default)]
    pub has_critical_outcome: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub outcome_counts: BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet24: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reputation_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reputation_checked_at: Option<String>,
    #[serde(default = "default_intel_source")]
    pub source: String,
}

fn default_intel_unknown() -> String {
    "Unknown".into()
}
fn default_intel_source() -> String {
    "neuropetra_sidecar".into()
}

impl IpIntelSummary {
    pub fn is_risky(&self) -> bool {
        if self
            .reputation_source
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("cdn_edge"))
            && !self.has_critical_outcome
            && self.composite_score < 40
        {
            return false;
        }
        self.composite_score >= 40
            || self.has_critical_outcome
            || matches!(
                self.verdict.to_ascii_lowercase().as_str(),
                "malicious" | "suspicious"
            )
    }

    pub fn to_prompt_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("ip".into(), Value::String(self.ip.clone()));
        obj.insert("verdict".into(), Value::String(self.verdict.clone()));
        obj.insert("score".into(), Value::from(self.composite_score));
        if let Some(rs) = self
            .reputation_source
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            obj.insert("reputation_source".into(), Value::String(rs.to_owned()));
        }
        if let Some(a) = self.abuse_score {
            obj.insert("abuse_score".into(), Value::from(a));
        }
        if let Some(v) = self.vt_malicious {
            obj.insert("vt_malicious".into(), Value::from(v));
        }
        if let Some(cc) = self.country_code.as_deref().filter(|s| !s.is_empty()) {
            obj.insert("country".into(), Value::String(cc.to_owned()));
        }
        if let Some(isp) = self.isp.as_deref().filter(|s| !s.is_empty()) {
            obj.insert("isp".into(), Value::String(isp.to_owned()));
        }
        if let Some(asn) = self.asn.as_deref().filter(|s| !s.is_empty()) {
            obj.insert("asn".into(), Value::String(asn.to_owned()));
        }
        if self.total_alert_count > 0 {
            obj.insert("total_alerts".into(), Value::from(self.total_alert_count));
        }
        if self.has_critical_outcome {
            obj.insert("critical_outcome".into(), Value::Bool(true));
        }
        if !self.outcome_counts.is_empty() {
            obj.insert(
                "outcomes".into(),
                serde_json::to_value(&self.outcome_counts).unwrap_or(Value::Null),
            );
        }
        if !self.attack_types.is_empty() {
            let top: Vec<String> = self.attack_types.iter().take(5).cloned().collect();
            obj.insert("attack_types".into(), serde_json::json!(top));
        }
        if !self.mitre_tactics.is_empty() {
            let top: Vec<String> = self.mitre_tactics.iter().take(5).cloned().collect();
            obj.insert("mitre_tactics".into(), serde_json::json!(top));
        }
        if !self.target_hosts.is_empty() {
            obj.insert(
                "target_hosts_count".into(),
                Value::from(self.target_hosts.len()),
            );
        }
        if let Some(sub) = self.subnet24.as_deref().filter(|s| !s.is_empty()) {
            obj.insert("subnet24".into(), Value::String(sub.to_owned()));
        }
        if !self.related_ips.is_empty() {
            obj.insert(
                "related_ips_count".into(),
                Value::from(self.related_ips.len()),
            );
        }
        if let Some(fs) = self.first_seen.as_deref().filter(|s| !s.is_empty()) {
            obj.insert("first_seen".into(), Value::String(fs.to_owned()));
        }
        if let Some(ls) = self.last_seen.as_deref().filter(|s| !s.is_empty()) {
            obj.insert("last_seen".into(), Value::String(ls.to_owned()));
        }
        Value::Object(obj)
    }
}

fn default_server_config_pre_scoring() -> PreScoringConfig {
    PreScoringConfig::default()
}

fn default_lane_divert_vuln() -> Vec<String> {
    [
        "23504", "23505", "19004", "19005", "19007", "19011", "19014", "81501", "81502", "81503",
        "81504", "81505", "81506", "81507", "81508", "81509", "81530", "81531", "81543", "81544",
        "81552", "81563", "81564", "87418", "87419", "87424", "87425", "87426", "87427",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}
fn default_lane_divert_health() -> Vec<String> {
    [
        "202", "203", "213", "216", "218", "220", "222", "231", "232", "235", "236", "239", "240",
        "560", "531", "1007", "5134", "5135", "5137", "5138", "5139", "5141", "30104", "30304",
        "30120", "30119", "403", "404", "405", "423", "424",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}
fn default_lane2_web_volume() -> Vec<String> {
    [
        "30411", "31151", "31533", "31163", "31162", "30116", "30117", "30202", "30316", "30317",
        "31161", "31320", "31333", "31335", "9505",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}
fn default_lane3_host_context() -> Vec<String> {
    [
        "550", "553", "592", "510", "2902", "2903", "2904", "517", "533", "555", "580", "581",
        "593", "2833", "5104", "5113", "5132", "5133", "5901", "5902", "5904", "7101", "80710",
        "80711", "80712", "80713", "80714", "80715", "80716", "80717", "80721", "80731", "80732",
        "80793", "80794",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}
fn default_lane_dpkg_rules() -> Vec<String> {
    ["2902", "2903", "2904"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect()
}
fn default_lane4_attack() -> Vec<String> {
    [
        "31510", "31103", "100023", "31153", "31152", "31154", "9510", "9551", "30109", "30310",
        "31316", "100011", "100013", "100029", "100034", "100040", "100041", "513", "518", "521",
        "408", "411", "412", "417", "425", "427", "428",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}
fn default_lane_official_noise() -> Vec<String> {
    ["100024", "2902", "2903", "2904"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect()
}
fn default_lane_always_report() -> Vec<String> {
    [
        "513", "518", "521", "100023", "99902", "99904", "99905", "99907", "99908", "99911",
        "99914", "99915", "99916", "99917", "99918", "99919",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}
fn default_tz_offset_minutes() -> i32 {
    420
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaneRoutingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_lane_divert_vuln")]
    pub divert_vuln_rule_ids: Vec<String>,
    #[serde(default = "default_lane_divert_health")]
    pub divert_agent_health_rule_ids: Vec<String>,
    #[serde(default = "default_lane2_web_volume")]
    pub lane2_web_volume_rule_ids: Vec<String>,
    #[serde(default = "default_lane3_host_context")]
    pub lane3_host_context_rule_ids: Vec<String>,
    #[serde(default = "default_lane_dpkg_rules")]
    pub dpkg_rule_ids: Vec<String>,
    #[serde(default = "default_lane4_attack")]
    pub lane4_attack_rule_ids: Vec<String>,
    #[serde(default = "default_lane_official_noise")]
    pub official_noise_rule_ids: Vec<String>,
    #[serde(default = "default_lane_always_report")]
    pub always_report_rule_ids: Vec<String>,
    #[serde(default)]
    pub approved_by: String,
    #[serde(default)]
    pub approved_at: Option<String>,
    #[serde(default = "default_true")]
    pub neuropetra_auto_pass: bool,
    #[serde(default = "default_tz_offset_minutes")]
    pub tz_offset_minutes: i32,
}

impl Default for LaneRoutingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            divert_vuln_rule_ids: default_lane_divert_vuln(),
            divert_agent_health_rule_ids: default_lane_divert_health(),
            lane2_web_volume_rule_ids: default_lane2_web_volume(),
            lane3_host_context_rule_ids: default_lane3_host_context(),
            dpkg_rule_ids: default_lane_dpkg_rules(),
            lane4_attack_rule_ids: default_lane4_attack(),
            official_noise_rule_ids: default_lane_official_noise(),
            always_report_rule_ids: default_lane_always_report(),
            approved_by: String::new(),
            approved_at: None,
            neuropetra_auto_pass: true,
            tz_offset_minutes: default_tz_offset_minutes(),
        }
    }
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
    #[serde(default)]
    pub ip_intel: IpIntelConfig,
    #[serde(default = "default_server_config_pre_scoring")]
    pub pre_scoring: PreScoringConfig,
    #[serde(default)]
    pub lane_routing: LaneRoutingConfig,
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
    pub ip_intel: ClientIpIntelConfig,
    pub pre_scoring: ClientPreScoringConfig,
    #[serde(default)]
    pub lane_routing: LaneRoutingConfig,
    #[serde(default)]
    pub lane_routing_defaults: LaneRoutingConfig,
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
            ip_intel: ClientIpIntelConfig::from(&c.ip_intel),
            pre_scoring: ClientPreScoringConfig::from(&c.pre_scoring),
            lane_routing: c.lane_routing.clone(),
            lane_routing_defaults: LaneRoutingConfig::default(),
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ai_model: String,
    #[serde(default)]
    pub first_seen: Option<String>,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_intel: Vec<IpIntelSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_score: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_score_route: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub score_signals: Vec<ScoreSignal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane_group_key: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rule_counts: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unique_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dpkg_same_hour: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ip_also_in_lane4: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub misp_match: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub misp_details: Vec<String>,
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
    pub skipped_seen_count: usize,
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
    pub pre_direct_count: usize,
    #[serde(default)]
    pub pre_dropped_count: usize,
    #[serde(default)]
    pub embedding_dedup_saved: usize,
    #[serde(default)]
    pub diverted_a_count: usize,
    #[serde(default)]
    pub diverted_b_count: usize,
    #[serde(default)]
    pub lane_1_count: usize,
    #[serde(default)]
    pub lane_2_count: usize,
    #[serde(default)]
    pub lane_3_count: usize,
    #[serde(default)]
    pub lane_4_count: usize,
    #[serde(default)]
    pub lane_groups_count: usize,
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
    #[serde(default)]
    pub skipped_seen_count: usize,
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
    pub pre_direct_count: usize,
    pub pre_dropped_count: usize,
    pub embedding_dedup_saved: usize,
    #[serde(default)]
    pub lane_routing_active: bool,
    #[serde(default)]
    pub diverted_a_count: usize,
    #[serde(default)]
    pub diverted_b_count: usize,
    #[serde(default)]
    pub lane_1_count: usize,
    #[serde(default)]
    pub lane_2_count: usize,
    #[serde(default)]
    pub lane_3_count: usize,
    #[serde(default)]
    pub lane_4_count: usize,
    #[serde(default)]
    pub lane_groups_count: usize,
    pub next_poll_at: Option<String>,
    pub worker_enabled: bool,
    pub ai_enabled: bool,
    pub worker_paused_at: Option<String>,
    pub unanalyzed_count: usize,
    pub ollama_configured: bool,
    pub wazuh_configured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreDroppedEntry {
    pub key: String,
    pub tenant: String,
    pub rule_id: String,
    pub rule_description: String,
    pub max_rule_level: i64,
    pub score: i32,
    #[serde(default)]
    pub signals: Vec<ScoreSignal>,
    pub count: usize,
    #[serde(default)]
    pub sample_agent: String,
    #[serde(default)]
    pub sample_ip: String,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_alerts: Vec<AlertWrapper>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreDroppedDetailResponse {
    pub ok: bool,
    pub entry: PreDroppedEntry,
    pub alerts: Vec<AlertWrapper>,
    pub fetched_from_wazuh: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmbeddingDedupEntry {
    pub key: String,
    pub tenant: String,
    pub representative_rule_id: String,
    #[serde(default)]
    pub representative_desc: String,
    pub merged_rule_id: String,
    #[serde(default)]
    pub merged_desc: String,
    #[serde(default)]
    pub similarity: f64,
    pub merged_candidates: usize,
    pub merged_alerts: usize,
    #[serde(default)]
    pub sample_agent: String,
    #[serde(default)]
    pub sample_ip: String,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_alerts: Vec<AlertWrapper>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmbeddingDedupDetailResponse {
    pub ok: bool,
    pub entry: EmbeddingDedupEntry,
    pub alerts: Vec<AlertWrapper>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DivertedGroupEntry {
    pub key: String,
    pub lane: String,
    pub tenant: String,
    pub agent: String,
    pub bucket_label: String,
    #[serde(default)]
    pub rule_counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub rule_descriptions: Vec<String>,
    pub alert_count: usize,
    #[serde(default)]
    pub max_rule_level: i64,
    #[serde(default)]
    pub first_seen: Option<String>,
    #[serde(default)]
    pub last_seen: Option<String>,
    #[serde(default)]
    pub unique_values: Vec<String>,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_alerts: Vec<AlertWrapper>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DivertedGroupDetailResponse {
    pub ok: bool,
    pub entry: DivertedGroupEntry,
    pub alerts: Vec<AlertWrapper>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LaneDailyStat {
    pub date: String,
    #[serde(default)]
    pub alerts_by_lane: BTreeMap<String, usize>,
    #[serde(default)]
    pub groups_by_lane: BTreeMap<String, usize>,
    #[serde(default)]
    pub noise_filtered_alerts: usize,
    #[serde(default)]
    pub auto_passed_groups: usize,
    #[serde(default)]
    pub llm_evaluated_groups: usize,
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
    pub pre_dropped_summary: BTreeMap<String, PreDroppedEntry>,
    #[serde(default)]
    pub embedding_dedup_summary: BTreeMap<String, EmbeddingDedupEntry>,
    #[serde(default)]
    pub diverted_vuln_groups: BTreeMap<String, DivertedGroupEntry>,
    #[serde(default)]
    pub diverted_agent_health_groups: BTreeMap<String, DivertedGroupEntry>,
    #[serde(default)]
    pub lane_daily_stats: BTreeMap<String, LaneDailyStat>,
    #[serde(default)]
    pub lane4_ip_seen_24h: BTreeMap<String, i64>,
    #[serde(default)]
    pub host_dpkg_hourly: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub rule_agent_daily_counts: BTreeMap<String, BTreeMap<String, usize>>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_intel: Vec<IpIntelSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_intel_summary: Option<String>,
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
#[serde(rename_all = "camelCase")]
pub struct TriageOverviewResponse {
    pub ok: bool,
    pub worker_enabled: bool,
    pub ai_enabled: bool,
    pub worker_paused_at: Option<String>,
    pub worker_status: WorkerStatusSnapshot,
    pub counts: VerdictCounts,
    pub batch24h_counts: VerdictCounts,
    pub batch24h_running: bool,
    pub tenants: Vec<String>,
    pub history_count: usize,
    pub exclusion_rules_count: usize,
    pub enabled_exclusion_rules_count: usize,
    pub evaluations_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupDetailResponse {
    pub ok: bool,
    pub source: String,
    pub group: TriageGroup,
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
    #[serde(default)]
    pub pre_dropped_alerts: usize,
    #[serde(default)]
    pub embedding_dedup_saved_total: usize,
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
    #[serde(default)]
    pub pre_dropped_entries: Vec<PreDroppedEntry>,
    #[serde(default)]
    pub embedding_dedup_entries: Vec<EmbeddingDedupEntry>,
    #[serde(default)]
    pub lane_routing_enabled: bool,
    #[serde(default)]
    pub diverted_vuln_groups: Vec<DivertedGroupEntry>,
    #[serde(default)]
    pub diverted_agent_health_groups: Vec<DivertedGroupEntry>,
    #[serde(default)]
    pub lane_daily_stats: Vec<LaneDailyStat>,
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
    pub rule_groups: Vec<String>,
    pub decoders: Vec<String>,
    pub locations: Vec<String>,
    pub response_bytes: Vec<u64>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub first_seen_ms: Option<i64>,
    pub last_seen_ms: Option<i64>,
    pub mitre: Option<Value>,
    pub max_rule_level: i64,
    pub normalized_path: String,
    pub http_statuses: BTreeMap<String, usize>,
    pub agents: Vec<AgentRef>,
    pub source_ips: Vec<String>,
    pub alerts: Vec<AlertWrapper>,
    pub samples: Vec<CandidateSample>,
    pub ip_intel: Vec<IpIntelSummary>,
    pub pre_score: Option<i32>,
    pub pre_score_route: Option<String>,
    pub score_signals: Vec<ScoreSignal>,
    pub lane: Option<String>,
    pub lane_group_key: Option<String>,
    pub rule_counts: BTreeMap<String, usize>,
    pub unique_values: Vec<String>,
    pub dpkg_same_hour: Vec<String>,
    pub ip_also_in_lane4: bool,
    pub misp_match: bool,
    pub misp_details: Vec<String>,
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
    pub size: Option<usize>,
    pub tenant: String,
    pub status: String,
    pub q: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiEvaluationEntry {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub group_id: String,
    pub source: String,
    pub tenant: String,
    pub incident_title: String,
    pub ai_model: String,
    pub ai_verdict: String,
    pub analyst_verdict: String,
    pub is_correct: bool,
    pub score: u8,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub alert_count: usize,
    #[serde(default)]
    pub ai_reasoning: String,
    #[serde(default)]
    pub evaluated_by: String,
}

#[derive(Debug, Clone, Default)]
pub struct AiEvalQuery {
    pub model: String,
    pub tenant: String,
    pub status: String,
    pub q: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiEvalSummary {
    pub total_evaluated: usize,
    pub correct_count: usize,
    pub incorrect_count: usize,
    pub accuracy_pct: f64,
    pub avg_score: f64,
    pub tp_precision_pct: f64,
    pub tp_recall_pct: f64,
    pub escalation_recall_pct: f64,
    pub false_negative_count: usize,
    pub false_positive_overcall_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiEvalModelRow {
    pub model: String,
    pub total: usize,
    pub correct: usize,
    pub incorrect: usize,
    pub accuracy_pct: f64,
    pub avg_score: f64,
    pub tp_recall_pct: f64,
    pub escalation_recall_pct: f64,
    pub false_negatives: usize,
    pub false_positives: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AiEvalConfusion {
    pub tp_as_tp: usize,
    pub tp_as_review: usize,
    pub tp_as_fp: usize,
    pub review_as_tp: usize,
    pub review_as_review: usize,
    pub review_as_fp: usize,
    pub fp_as_tp: usize,
    pub fp_as_review: usize,
    pub fp_as_fp: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiEvalPendingGroup {
    pub group_id: String,
    pub source: String,
    pub tenant: String,
    pub incident_title: String,
    pub ai_verdict: String,
    pub ai_model: String,
    pub max_rule_level: i64,
    pub severity_label: String,
    pub alert_count: usize,
    pub rule_ids: Vec<String>,
    pub ai_reasoning: String,
    pub last_seen: Option<String>,
    pub evaluated: bool,
    pub existing_analyst_verdict: Option<String>,
    pub existing_score: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiEvaluationsResponse {
    pub ok: bool,
    pub summary: AiEvalSummary,
    pub by_model: Vec<AiEvalModelRow>,
    pub confusion: AiEvalConfusion,
    pub models: Vec<String>,
    pub tenants: Vec<String>,
    pub items: Vec<AiEvaluationEntry>,
    pub pending_groups: Vec<AiEvalPendingGroup>,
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
