use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde_json::Value;
use url::Url;

use crate::services::triage::models::{ExclusionRule, now_iso, random_hex};

pub const VALID_EXCLUSION_TARGETS: &[&str] = &[
    "path",
    "filename",
    "rule_description",
    "rule_id",
    "http_status",
    "src_ip",
    "agent_name",
    "user_agent",
    "referer",
    "full_log",
];

pub const VALID_EXCLUSION_MODES: &[&str] = &["wildcard", "contains", "starts_with", "regex"];

pub static ATTACK_SIGNATURE_RULE_IDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "31103", "31104", "31105", "31106", "31107", "31109", "31110", "31166", "31167", "31168",
        "31169",
    ])
});

static RE_UA_LOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"HTTP/[12](?:\.\d)?"\s+[1-5]\d\d\s+\S+\s+"[^"]*"\s+"([^"]+)""#).unwrap()
});
static RE_REF_LOG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"HTTP/[12](?:\.\d)?"\s+[1-5]\d\d\s+\S+\s+"([^"]+)""#).unwrap()
});
static RE_HTTP_PATH: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r#"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^\s"']+)"#)
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_HTTP_STATUS_CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[1-5]\d{2}$").unwrap());
static RE_HTTP_STATUS_LOG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"HTTP/[12](?:\.\d)?"\s+([1-5]\d\d)\b"#).unwrap());
static RE_HTTP_BYTES_LOG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"HTTP/[12](?:\.\d)?"\s+[1-5]\d\d\s+(\d+)\b"#).unwrap());
static RE_UUID_PATH: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_HEX_PATH: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"/[0-9a-f]{24,}")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_FILENAME_EXT: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"\.[a-z0-9]{1,8}$")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_PRIVATE_IP: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|fc|fd|fe80)")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_SAFE_QUERY_PATH: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"/(?:webservice/rest/server\.php|lib/ajax/service(?:-nologin)?\.php|apicms)")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_SAFE_QUERY_VAL: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"^[a-z0-9_.-]{3,80}$")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_UA_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(
        r"(MoodleMobile|HealthCheck|UptimeRobot|GuzzleHttp|okhttp|WordPress|Googlebot|Bingbot|curl|python-requests)",
    )
    .case_insensitive(true)
    .build()
    .unwrap()
});
static RE_SRC_IP_PATH: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"/(?:api|apicms|webservice|webhook|sync|cron)")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_REF_PATH: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"/(?:edit\.php|quiz|cms)")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_REF_HOST: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"^https?://([^/:?#]+)")
        .case_insensitive(true)
        .build()
        .unwrap()
});
static RE_PARAM_NORM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/:(?:id|uuid|hex)\b").unwrap());
static RE_DIGITS_4PLUS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{4,}").unwrap());
static RE_ISO_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+")
        .unwrap()
});
static RE_SYSLOG_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+").unwrap());
static RE_IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap());
static RE_WHITESPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionEvaluation {
    pub excluded: bool,
    pub rule_id: String,
    pub rule_label: String,
}

pub fn json_str<'a>(val: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = val;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str()
}

pub fn json_scalar_string(val: &Value, path: &[&str]) -> Option<String> {
    let mut cur = val;
    for key in path {
        cur = cur.get(*key)?;
    }
    match cur {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn extract_alert_timestamp(raw: &Value) -> Option<String> {
    json_str(raw, &["@timestamp"])
        .or_else(|| json_str(raw, &["timestamp"]))
        .or_else(|| json_str(raw, &["ts"]))
        .map(|s| s.to_owned())
}

pub fn extract_src_ip(raw: &Value) -> String {
    json_scalar_string(raw, &["data", "srcip"])
        .or_else(|| json_scalar_string(raw, &["data", "src_ip"]))
        .or_else(|| json_scalar_string(raw, &["data", "win", "eventdata", "ipAddress"]))
        .or_else(|| json_scalar_string(raw, &["srcip"]))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

pub fn extract_user_agent(raw: &Value) -> String {
    let direct = json_scalar_string(raw, &["data", "http_user_agent"])
        .or_else(|| json_scalar_string(raw, &["data", "user_agent"]))
        .or_else(|| json_scalar_string(raw, &["data", "http", "user_agent"]))
        .or_else(|| json_scalar_string(raw, &["user_agent"]))
        .unwrap_or_default();
    let trimmed = direct.trim();
    if !trimmed.is_empty() && trimmed != "-" {
        return trimmed.to_owned();
    }
    let full_log = json_str(raw, &["full_log"]).unwrap_or_default();
    if let Some(cap) = RE_UA_LOG.captures(full_log)
        && let Some(m) = cap.get(1)
    {
        let s = m.as_str().trim();
        if !s.is_empty() && s != "-" {
            return s.to_owned();
        }
    }
    String::new()
}

pub fn extract_referer(raw: &Value) -> String {
    let direct = json_scalar_string(raw, &["data", "http_referer"])
        .or_else(|| json_scalar_string(raw, &["data", "referer"]))
        .or_else(|| json_scalar_string(raw, &["data", "http", "referer"]))
        .or_else(|| json_scalar_string(raw, &["referer"]))
        .unwrap_or_default();
    let trimmed = direct.trim();
    if !trimmed.is_empty() && trimmed != "-" {
        return trimmed.to_owned();
    }
    let full_log = json_str(raw, &["full_log"]).unwrap_or_default();
    if let Some(cap) = RE_REF_LOG.captures(full_log)
        && let Some(m) = cap.get(1)
    {
        let s = m.as_str().trim();
        if !s.is_empty() && s != "-" {
            return s.to_owned();
        }
    }
    String::new()
}

pub fn extract_path_candidates(raw: &Value) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut push = |val: Option<String>| {
        if let Some(s) = val {
            let trimmed = s.trim().to_owned();
            if !trimmed.is_empty() && !candidates.contains(&trimmed) {
                candidates.push(trimmed);
            }
        }
    };
    push(json_scalar_string(raw, &["data", "url"]));
    push(json_scalar_string(raw, &["data", "uri"]));
    push(json_scalar_string(raw, &["data", "http", "url"]));
    push(json_scalar_string(raw, &["data", "http", "path"]));
    push(json_scalar_string(
        raw,
        &["data", "win", "eventdata", "targetFilename"],
    ));

    let full_log = json_str(raw, &["full_log"]).unwrap_or_default();
    if let Some(cap) = RE_HTTP_PATH.captures(full_log)
        && let Some(m) = cap.get(1)
    {
        push(Some(m.as_str().to_owned()));
    }
    candidates
}

pub fn extract_http_status(raw: &Value) -> String {
    let candidates = [
        json_scalar_string(raw, &["data", "http_status"]),
        json_scalar_string(raw, &["data", "status"]),
        json_scalar_string(raw, &["data", "http", "status_code"]),
        json_scalar_string(raw, &["data", "id"]),
    ];
    for c in candidates.into_iter().flatten() {
        let s = c.trim();
        if RE_HTTP_STATUS_CODE.is_match(s) {
            return s.to_owned();
        }
    }
    let full_log = json_str(raw, &["full_log"]).unwrap_or_default();
    if let Some(cap) = RE_HTTP_STATUS_LOG.captures(full_log)
        && let Some(m) = cap.get(1)
    {
        return m.as_str().to_owned();
    }
    String::new()
}

pub fn extract_response_bytes(raw: &Value) -> Option<u64> {
    let field_paths: &[&[&str]] = &[
        &["data", "bytes"],
        &["data", "size"],
        &["data", "response_bytes"],
        &["data", "http", "length"],
        &["data", "http", "bytes"],
        &["data", "http", "response_bytes"],
    ];
    for path in field_paths {
        let mut cur = Some(raw);
        for seg in *path {
            cur = cur.and_then(|v| v.get(*seg));
        }
        if let Some(val) = cur {
            if let Some(n) = val.as_u64() {
                return Some(n);
            }
            if let Some(s) = val.as_str()
                && let Ok(n) = s.trim().parse::<u64>()
            {
                return Some(n);
            }
        }
    }
    let full_log = json_str(raw, &["full_log"]).unwrap_or_default();
    if let Some(cap) = RE_HTTP_BYTES_LOG.captures(full_log)
        && let Some(m) = cap.get(1)
        && let Ok(n) = m.as_str().parse::<u64>()
    {
        return Some(n);
    }
    None
}

pub fn extract_filename_candidates(raw: &Value) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut push = |val: Option<String>| {
        let Some(s) = val else { return };
        let trimmed = s.trim().to_owned();
        if trimmed.is_empty() {
            return;
        }
        if !candidates.contains(&trimmed) {
            candidates.push(trimmed.clone());
        }
        let no_query = trimmed.split('?').next().unwrap_or("");
        if let Some(base) = no_query.split(['/', '\\']).rfind(|p| !p.is_empty()) {
            let base_owned = base.to_owned();
            if !candidates.contains(&base_owned) {
                candidates.push(base_owned);
            }
        }
    };

    push(json_scalar_string(raw, &["syscheck", "path"]));
    push(json_scalar_string(
        raw,
        &["data", "win", "eventdata", "targetFilename"],
    ));
    push(json_scalar_string(raw, &["data", "file"]));
    push(json_scalar_string(raw, &["data", "filename"]));
    push(json_scalar_string(raw, &["data", "path"]));

    for url_path in extract_path_candidates(raw) {
        let no_query = url_path.split('?').next().unwrap_or("").trim().to_owned();
        if let Some(last_seg) = no_query.split('/').rfind(|p| !p.is_empty())
            && RE_FILENAME_EXT.is_match(last_seg)
        {
            if !candidates.contains(&no_query) {
                candidates.push(no_query.clone());
            }
            let last_owned = last_seg.to_owned();
            if !candidates.contains(&last_owned) {
                candidates.push(last_owned);
            }
        }
    }
    candidates
}

pub fn normalize_path(raw_path: &str) -> String {
    let s = raw_path.trim();
    if s.is_empty() {
        return String::new();
    }
    let no_query = s.split('?').next().unwrap_or("");
    let step1 = RE_UUID_PATH.replace_all(no_query, "/:uuid");
    let step2 = RE_HEX_PATH.replace_all(&step1, "/:hex");
    let step3 = step2
        .split('/')
        .enumerate()
        .map(|(idx, seg)| {
            if idx > 0 && !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                ":id"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    step3.chars().take(140).collect()
}

pub fn normalize_string_list_value(val: Option<&Value>, max_items: usize, max_item_len: usize) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    let raw_items: Vec<String> = match v {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| match item {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            })
            .collect(),
        Value::String(s) => s
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for item in raw_items {
        let trimmed: String = item.trim().chars().take(max_item_len).collect();
        if !trimmed.is_empty() && !out.contains(&trimmed) {
            out.push(trimmed);
            if out.len() >= max_items {
                break;
            }
        }
    }
    out
}

pub fn normalize_tenant_scope(val: &str) -> String {
    let s = val.trim().to_ascii_lowercase();
    if s.is_empty() || s == "*" || s == "all" || s == "global" {
        return String::new();
    }
    s.chars().take(80).collect()
}

pub fn sanitize_exclusion_rule_value(raw: &Value, idx: usize) -> Option<ExclusionRule> {
    let raw_target = raw.get("target").and_then(Value::as_str).unwrap_or("path").trim();
    let target = if VALID_EXCLUSION_TARGETS.contains(&raw_target) {
        raw_target.to_owned()
    } else {
        "path".to_owned()
    };
    let raw_mode = raw.get("mode").and_then(Value::as_str).unwrap_or("contains").trim();
    let mode = if VALID_EXCLUSION_MODES.contains(&raw_mode) {
        raw_mode.to_owned()
    } else {
        "contains".to_owned()
    };
    let pattern: String = raw
        .get("pattern")
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().chars().take(300).collect()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_default();
    if pattern.is_empty() {
        return None;
    }

    let id = raw
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("ex_{idx}_{}", random_hex(3)));

    let raw_source = raw
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let inferred_default = id.starts_with("ex-path-") || id.starts_with("ex-log-");
    let source = if matches!(raw_source, "auto_ignore" | "default" | "manual" | "ai_suggest") {
        raw_source.to_owned()
    } else if inferred_default {
        "default".to_owned()
    } else {
        "manual".to_owned()
    };

    let tenant = raw
        .get("tenant")
        .and_then(Value::as_str)
        .map(normalize_tenant_scope)
        .unwrap_or_default();

    let rule_ids = normalize_string_list_value(
        raw.get("ruleIds").or_else(|| raw.get("rule_ids")),
        10,
        24,
    );
    let http_statuses = normalize_string_list_value(
        raw.get("httpStatuses").or_else(|| raw.get("http_statuses")),
        10,
        8,
    );
    let src_ips = normalize_string_list_value(
        raw.get("srcIps").or_else(|| raw.get("src_ips")),
        12,
        64,
    );
    let user_agent: String = raw
        .get("userAgent")
        .or_else(|| raw.get("user_agent"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .chars()
        .take(120)
        .collect();
    let referer: String = raw
        .get("referer")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .chars()
        .take(160)
        .collect();
    let enabled = raw.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    let created_at = raw
        .get("createdAt")
        .and_then(Value::as_str)
        .map(|s| s.to_owned());
    let note: String = raw
        .get("note")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .chars()
        .take(120)
        .collect();

    Some(ExclusionRule {
        id,
        tenant,
        target,
        mode,
        pattern,
        rule_ids,
        http_statuses,
        src_ips,
        user_agent,
        referer,
        enabled,
        source,
        created_at,
        note,
    })
}

pub fn sanitize_exclusion_rule_struct(mut rule: ExclusionRule, idx: usize) -> Option<ExclusionRule> {
    rule.pattern = rule.pattern.trim().chars().take(300).collect();
    if rule.pattern.is_empty() {
        return None;
    }
    if !VALID_EXCLUSION_TARGETS.contains(&rule.target.as_str()) {
        rule.target = "path".into();
    }
    if !VALID_EXCLUSION_MODES.contains(&rule.mode.as_str()) {
        rule.mode = "contains".into();
    }
    if rule.id.trim().is_empty() {
        rule.id = format!("ex_{idx}_{}", random_hex(3));
    }
    let inferred_default = rule.id.starts_with("ex-path-") || rule.id.starts_with("ex-log-");
    if !matches!(
        rule.source.as_str(),
        "auto_ignore" | "default" | "manual" | "ai_suggest"
    ) {
        rule.source = if inferred_default {
            "default".into()
        } else {
            "manual".into()
        };
    }
    rule.tenant = normalize_tenant_scope(&rule.tenant);
    rule.user_agent = rule.user_agent.trim().chars().take(120).collect();
    rule.referer = rule.referer.trim().chars().take(160).collect();
    rule.note = rule.note.trim().chars().take(120).collect();
    Some(rule)
}

pub fn is_overly_broad_path_pattern(pattern: &str) -> bool {
    let s = pattern.trim();
    if matches!(s, "" | "/" | "*" | "/*" | "**" | "/**") {
        return true;
    }
    let cleaned = s.split('?').next().unwrap_or("");
    let segs: Vec<&str> = cleaned.split('/').filter(|p| !p.is_empty()).collect();
    if segs.len() <= 1 && (cleaned.ends_with('/') || matches!(segs.first().copied(), Some("*" | "**"))) {
        return true;
    }
    if segs.len() == 2 && matches!(segs[1], "*" | "**") && cleaned.starts_with('/') {
        return true;
    }
    false
}

fn longest_common_substring(strings: &[String], min_len: usize) -> String {
    if strings.is_empty() {
        return String::new();
    }
    if strings.len() == 1 {
        return strings[0].clone();
    }
    let base = strings
        .iter()
        .min_by_key(|s| s.chars().count())
        .unwrap();
    let chars: Vec<(usize, char)> = base.char_indices().collect();
    let max_len = chars.len().min(100);
    for len in (min_len..=max_len).rev() {
        for start in 0..=chars.len() - len {
            let start_byte = chars[start].0;
            let end_byte = if start + len < chars.len() {
                chars[start + len].0
            } else {
                base.len()
            };
            let sub = &base[start_byte..end_byte];
            if sub.trim().chars().count() < min_len {
                continue;
            }
            if strings.iter().all(|s| s.contains(sub)) {
                return sub.trim().to_owned();
            }
        }
    }
    String::new()
}

fn common_path_prefix(paths: &[String]) -> String {
    if paths.len() < 2 {
        return String::new();
    }
    let mut prefix = paths[0].clone();
    for p in &paths[1..] {
        while !prefix.is_empty() && !p.starts_with(&prefix) {
            prefix.pop();
        }
        if prefix.is_empty() {
            break;
        }
    }
    let Some(slash_idx) = prefix.rfind('/') else {
        return String::new();
    };
    if slash_idx == 0 {
        return String::new();
    }
    let clean = &prefix[..=slash_idx];
    let seg_count = clean.split('/').filter(|s| !s.is_empty()).count();
    if seg_count >= 2 && clean.len() >= 6 {
        clean.to_owned()
    } else {
        String::new()
    }
}

fn is_private_ip(ip: &str) -> bool {
    RE_PRIVATE_IP.is_match(ip.trim())
}

fn extract_safe_query_lock(raw_url: &str) -> (String, String) {
    let s = raw_url.trim();
    let Some(q_idx) = s.find('?') else {
        return (s.to_owned(), String::new());
    };
    let clean_path = s[..q_idx].trim().to_owned();
    let query_str = &s[q_idx + 1..];
    if !RE_SAFE_QUERY_PATH.is_match(&clean_path) {
        return (clean_path, String::new());
    }
    for param in query_str.split('&') {
        let mut parts = param.splitn(2, '=');
        let Some(k) = parts.next() else { continue };
        let Some(v) = parts.next() else { continue };
        if k.is_empty() || v.is_empty() {
            continue;
        }
        let key_low = k.to_ascii_lowercase();
        if (key_low == "wsfunction" || key_low == "info") && RE_SAFE_QUERY_VAL.is_match(v) {
            return (clean_path, format!("{k}={v}"));
        }
    }
    (clean_path, String::new())
}

#[derive(Default)]
struct DerivedLocks {
    rule_ids: Vec<String>,
    http_statuses: Vec<String>,
    src_ips: Vec<String>,
    user_agent: String,
    referer: String,
}

fn derive_locks_for_bucket(bucket_raws: &[&Value], clean_path: &str) -> DerivedLocks {
    let mut rule_ids = Vec::new();
    let mut statuses = Vec::new();
    let mut ip_set = Vec::new();
    let mut ua_counts: HashMap<String, usize> = HashMap::new();
    let mut ref_hosts = Vec::new();

    for r in bucket_raws {
        let rid = json_scalar_string(r, &["rule", "id"]).unwrap_or_default();
        let rid = rid.trim().to_owned();
        if !rid.is_empty()
            && !ATTACK_SIGNATURE_RULE_IDS.contains(rid.as_str())
            && !rule_ids.contains(&rid)
        {
            rule_ids.push(rid);
        }

        let st = extract_http_status(r);
        if !st.is_empty() && !statuses.contains(&st) {
            statuses.push(st);
        }

        let ip = extract_src_ip(r);
        if !ip.is_empty() && !ip_set.contains(&ip) {
            ip_set.push(ip);
        }

        let ua = extract_user_agent(r);
        if !ua.is_empty() {
            let key = if let Some(cap) = RE_UA_TOKEN.captures(&ua)
                && let Some(m) = cap.get(1)
            {
                m.as_str().to_owned()
            } else if ua.chars().count() <= 40 {
                ua
            } else {
                String::new()
            };
            if !key.is_empty() {
                *ua_counts.entry(key).or_insert(0) += 1;
            }
        }

        let referer = extract_referer(r);
        if !referer.is_empty() {
            let host = Url::parse(&referer)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .or_else(|| {
                    RE_REF_HOST
                        .captures(&referer)
                        .and_then(|c| c.get(1))
                        .map(|m| m.as_str().to_ascii_lowercase())
                });
            if let Some(h) = host
                && !ref_hosts.contains(&h)
            {
                ref_hosts.push(h);
            }
        }
    }

    rule_ids.truncate(5);
    let http_statuses = if (1..=3).contains(&statuses.len()) {
        statuses.clone()
    } else {
        Vec::new()
    };

    let mut user_agent = String::new();
    if !ua_counts.is_empty() && !bucket_raws.is_empty() {
        let threshold = ((bucket_raws.len() as f64) * 0.8).ceil().max(1.0) as usize;
        if let Some((top_ua, count)) = ua_counts.into_iter().max_by_key(|(_, cnt)| *cnt)
            && count >= threshold
        {
            user_agent = top_ua;
        }
    }

    let mut src_ips = Vec::new();
    if ip_set.len() == 1 {
        let single_ip = &ip_set[0];
        if is_private_ip(single_ip) || RE_SRC_IP_PATH.is_match(clean_path) {
            src_ips.push(single_ip.clone());
        }
    }

    let mut referer = String::new();
    if ref_hosts.len() == 1 && (statuses.iter().any(|s| s == "303") || RE_REF_PATH.is_match(clean_path)) {
        referer = ref_hosts[0].clone();
    }

    DerivedLocks {
        rule_ids,
        http_statuses,
        src_ips,
        user_agent,
        referer,
    }
}

fn build_specific_path_rule(
    norm_path: &str,
    exact_path: &str,
    note: &str,
    now_str: &str,
    tenant: &str,
    query_param_lock: &str,
    locks: DerivedLocks,
) -> ExclusionRule {
    let np = norm_path.trim();
    let has_param = RE_PARAM_NORM.is_match(np);
    let tenant_scope = normalize_tenant_scope(tenant);
    let q_lock = query_param_lock.trim();

    if !q_lock.is_empty() && !has_param {
        let base = if exact_path.is_empty() { np } else { exact_path };
        return ExclusionRule {
            id: format!("ex_auto_{}", random_hex(3)),
            tenant: tenant_scope,
            target: "path".into(),
            mode: "contains".into(),
            pattern: format!("{base}?{q_lock}").chars().take(160).collect(),
            rule_ids: locks.rule_ids,
            http_statuses: locks.http_statuses,
            src_ips: locks.src_ips,
            user_agent: locks.user_agent,
            referer: locks.referer,
            enabled: true,
            source: "auto_ignore".into(),
            created_at: Some(now_str.to_owned()),
            note: note.to_owned(),
        };
    }

    if has_param {
        let wildcard_pattern: String = RE_PARAM_NORM
            .replace_all(np, "/*")
            .chars()
            .take(160)
            .collect();
        if !is_overly_broad_path_pattern(&wildcard_pattern) {
            return ExclusionRule {
                id: format!("ex_auto_{}", random_hex(3)),
                tenant: tenant_scope,
                target: "path".into(),
                mode: "wildcard".into(),
                pattern: wildcard_pattern,
                rule_ids: locks.rule_ids,
                http_statuses: locks.http_statuses,
                src_ips: locks.src_ips,
                user_agent: locks.user_agent,
                referer: locks.referer,
                enabled: true,
                source: "auto_ignore".into(),
                created_at: Some(now_str.to_owned()),
                note: note.to_owned(),
            };
        }
    }

    let fallback_pat = if exact_path.is_empty() { np } else { exact_path };
    ExclusionRule {
        id: format!("ex_auto_{}", random_hex(3)),
        tenant: tenant_scope,
        target: "path".into(),
        mode: "contains".into(),
        pattern: fallback_pat.chars().take(140).collect(),
        rule_ids: locks.rule_ids,
        http_statuses: locks.http_statuses,
        src_ips: locks.src_ips,
        user_agent: locks.user_agent,
        referer: locks.referer,
        enabled: true,
        source: "auto_ignore".into(),
        created_at: Some(now_str.to_owned()),
        note: note.to_owned(),
    }
}

pub fn derive_exclusion_rules_from_alerts(
    alerts: &[Value],
    fallback_title: &str,
    tenant: &str,
) -> Vec<ExclusionRule> {
    let raws: Vec<&Value> = alerts
        .iter()
        .filter_map(|a| {
            let inner = a.get("raw_wazuh_alert").unwrap_or(a);
            inner.is_object().then_some(inner)
        })
        .collect();
    if raws.is_empty() {
        return Vec::new();
    }

    let first_desc = json_str(raws[0], &["rule", "description"])
        .unwrap_or("")
        .trim();
    let title_part = if !fallback_title.trim().is_empty() {
        fallback_title.trim()
    } else if !first_desc.is_empty() {
        first_desc
    } else {
        "Abaikan analis"
    };
    let note: String = format!("Auto-exclude: {title_part}")
        .chars()
        .take(120)
        .collect();
    let now_str = now_iso();
    let tenant_raw = if !tenant.trim().is_empty() {
        tenant.trim()
    } else {
        json_str(raws[0], &["agent", "labels", "tenant"]).unwrap_or("")
    };
    let tenant_slug = normalize_tenant_scope(tenant_raw);

    struct Bucket<'a> {
        norm_path: String,
        sample_exact: String,
        query_param_lock: String,
        raws: Vec<&'a Value>,
    }

    let mut raw_paths = Vec::new();
    let mut norm_buckets: BTreeMap<String, Bucket<'_>> = BTreeMap::new();
    for &r in &raws {
        let p = extract_path_candidates(r).into_iter().next().unwrap_or_default();
        let (clean_path, query_param_lock) = extract_safe_query_lock(&p);
        if clean_path.is_empty() || clean_path == "/" || clean_path.len() < 2 {
            continue;
        }
        raw_paths.push(clean_path.clone());
        let np = {
            let n = normalize_path(&clean_path);
            if n.is_empty() { clean_path.clone() } else { n }
        };
        if np.is_empty() || np == "/" {
            continue;
        }
        let b_key = if query_param_lock.is_empty() {
            np.clone()
        } else {
            format!("{np}?{query_param_lock}")
        };
        let entry = norm_buckets.entry(b_key).or_insert_with(|| Bucket {
            norm_path: np,
            sample_exact: clean_path,
            query_param_lock,
            raws: Vec::new(),
        });
        entry.raws.push(r);
    }

    if !norm_buckets.is_empty() {
        const MAX_AUTO_RULES: usize = 8;
        let mut sorted: Vec<Bucket<'_>> = norm_buckets.into_values().collect();
        sorted.sort_by_key(|a| std::cmp::Reverse(a.raws.len()));

        if sorted.len() <= MAX_AUTO_RULES {
            return sorted
                .into_iter()
                .map(|b| {
                    let locks = derive_locks_for_bucket(&b.raws, &b.sample_exact);
                    build_specific_path_rule(
                        &b.norm_path,
                        &b.sample_exact,
                        &note,
                        &now_str,
                        &tenant_slug,
                        &b.query_param_lock,
                        locks,
                    )
                })
                .collect();
        }

        let shared_prefix = common_path_prefix(&raw_paths);
        if !shared_prefix.is_empty() && !is_overly_broad_path_pattern(&shared_prefix) {
            let locks = derive_locks_for_bucket(&raws, &shared_prefix);
            return vec![ExclusionRule {
                id: format!("ex_auto_{}", random_hex(3)),
                tenant: tenant_slug,
                target: "path".into(),
                mode: "starts_with".into(),
                pattern: shared_prefix,
                rule_ids: locks.rule_ids,
                http_statuses: locks.http_statuses,
                src_ips: locks.src_ips,
                user_agent: locks.user_agent,
                referer: locks.referer,
                enabled: true,
                source: "auto_ignore".into(),
                created_at: Some(now_str),
                note,
            }];
        }

        return sorted
            .into_iter()
            .take(MAX_AUTO_RULES)
            .map(|b| {
                let locks = derive_locks_for_bucket(&b.raws, &b.sample_exact);
                build_specific_path_rule(
                    &b.norm_path,
                    &b.sample_exact,
                    &note,
                    &now_str,
                    &tenant_slug,
                    &b.query_param_lock,
                    locks,
                )
            })
            .collect();
    }

    let all_locks = derive_locks_for_bucket(&raws, "");

    let mut file_names = Vec::new();
    for &r in &raws {
        let f = json_str(r, &["syscheck", "path"])
            .or_else(|| json_str(r, &["data", "win", "eventdata", "targetFilename"]))
            .or_else(|| json_str(r, &["data", "filename"]))
            .or_else(|| json_str(r, &["data", "file"]))
            .unwrap_or("")
            .trim()
            .to_owned();
        if !f.is_empty() && !file_names.contains(&f) {
            file_names.push(f);
        }
    }
    if !file_names.is_empty() && file_names.len() <= 5 {
        return file_names
            .into_iter()
            .map(|fn_name| {
                let wildcarded = RE_DIGITS_4PLUS.replace_all(&fn_name, "*").into_owned();
                let use_wild = wildcarded != fn_name && wildcarded.contains('*');
                let pat = if use_wild { wildcarded } else { fn_name };
                ExclusionRule {
                    id: format!("ex_auto_{}", random_hex(3)),
                    tenant: tenant_slug.clone(),
                    target: "filename".into(),
                    mode: if use_wild {
                        "wildcard".into()
                    } else {
                        "contains".into()
                    },
                    pattern: pat.chars().take(140).collect(),
                    rule_ids: all_locks.rule_ids.clone(),
                    http_statuses: Vec::new(),
                    src_ips: Vec::new(),
                    user_agent: String::new(),
                    referer: String::new(),
                    enabled: true,
                    source: "auto_ignore".into(),
                    created_at: Some(now_str.clone()),
                    note: note.clone(),
                }
            })
            .collect();
    }

    let clean_logs: Vec<String> = raws
        .iter()
        .map(|r| {
            let raw_log = json_str(r, &["full_log"]).unwrap_or("");
            let s1 = RE_ISO_PREFIX.replace(raw_log, "");
            let s2 = RE_SYSLOG_PREFIX.replace(&s1, "");
            let s3 = RE_IPV4.replace_all(&s2, "");
            let s4 = RE_WHITESPACE.replace_all(&s3, " ");
            s4.trim().to_owned()
        })
        .filter(|s| s.len() >= 6)
        .collect();

    if clean_logs.len() >= 2 {
        let slice_end = clean_logs.len().min(5);
        let common = longest_common_substring(&clean_logs[..slice_end], 12);
        if !common.is_empty() {
            return vec![ExclusionRule {
                id: format!("ex_auto_{}", random_hex(3)),
                tenant: tenant_slug,
                target: "full_log".into(),
                mode: "contains".into(),
                pattern: common.chars().take(100).collect(),
                rule_ids: all_locks.rule_ids,
                http_statuses: all_locks.http_statuses,
                src_ips: all_locks.src_ips,
                user_agent: all_locks.user_agent,
                referer: all_locks.referer,
                enabled: true,
                source: "auto_ignore".into(),
                created_at: Some(now_str),
                note,
            }];
        }
    } else if clean_logs.len() == 1 {
        return vec![ExclusionRule {
            id: format!("ex_auto_{}", random_hex(3)),
            tenant: tenant_slug,
            target: "full_log".into(),
            mode: "contains".into(),
            pattern: clean_logs[0].chars().take(90).collect(),
            rule_ids: all_locks.rule_ids,
            http_statuses: all_locks.http_statuses,
            src_ips: all_locks.src_ips,
            user_agent: all_locks.user_agent,
            referer: all_locks.referer,
            enabled: true,
            source: "auto_ignore".into(),
            created_at: Some(now_str),
            note,
        }];
    }

    let fallback_src = if !first_desc.is_empty() {
        first_desc
    } else {
        fallback_title.trim()
    };
    let fallback: String = fallback_src.chars().take(100).collect();
    if fallback.is_empty() {
        return Vec::new();
    }
    vec![ExclusionRule {
        id: format!("ex_auto_{}", random_hex(3)),
        tenant: tenant_slug,
        target: "rule_description".into(),
        mode: "contains".into(),
        pattern: fallback,
        rule_ids: all_locks.rule_ids,
        http_statuses: all_locks.http_statuses,
        src_ips: all_locks.src_ips,
        user_agent: all_locks.user_agent,
        referer: all_locks.referer,
        enabled: true,
        source: "auto_ignore".into(),
        created_at: Some(now_str),
        note,
    }]
}

pub fn derive_exclusion_rule_from_alerts(
    alerts: &[Value],
    fallback_title: &str,
    tenant: &str,
) -> Option<ExclusionRule> {
    derive_exclusion_rules_from_alerts(alerts, fallback_title, tenant)
        .into_iter()
        .next()
}

pub fn compile_wildcard_regex(pattern: &str, target: &str) -> Result<Regex, regex::Error> {
    let trimmed = pattern.trim();
    let mut escaped = String::with_capacity(trimmed.len() * 2);
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' => {
                if chars.peek() == Some(&'*') {
                    chars.next();
                    escaped.push_str(".*");
                } else if target == "path" || target == "filename" {
                    escaped.push_str("[^/]*");
                } else {
                    escaped.push_str(".*");
                }
            }
            '.' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    let anchored = matches!(
        target,
        "path" | "filename" | "rule_id" | "src_ip" | "agent_name"
    );
    let expr = if anchored {
        format!("^{escaped}$")
    } else {
        escaped
    };
    RegexBuilder::new(&expr)
        .case_insensitive(true)
        .size_limit(256 * 1024)
        .dfa_size_limit(256 * 1024)
        .build()
}

pub fn matches_rule(candidates: &[String], rule: &ExclusionRule) -> bool {
    if !rule.enabled || rule.pattern.trim().is_empty() {
        return false;
    }
    let needle = rule.pattern.trim();
    let needle_lower = needle.to_ascii_lowercase();

    let compiled_re = if rule.mode == "regex" {
        match RegexBuilder::new(needle)
            .case_insensitive(true)
            .size_limit(256 * 1024)
            .dfa_size_limit(256 * 1024)
            .build()
        {
            Ok(r) => Some(r),
            Err(_) => return false,
        }
    } else if rule.mode == "wildcard" {
        match compile_wildcard_regex(needle, &rule.target) {
            Ok(r) => Some(r),
            Err(_) => return false,
        }
    } else {
        None
    };

    for val in candidates {
        if val.is_empty() {
            continue;
        }
        match rule.mode.as_str() {
            "regex" => {
                if let Some(re) = &compiled_re
                    && re.is_match(val)
                {
                    return true;
                }
            }
            "wildcard" => {
                let target_str = if rule.target == "path"
                    && !needle.contains('?')
                    && !needle.contains('=')
                {
                    val.split('?').next().unwrap_or("").trim()
                } else {
                    val.as_str()
                };
                if let Some(re) = &compiled_re
                    && re.is_match(target_str)
                {
                    return true;
                }
            }
            "starts_with" => {
                if val.to_ascii_lowercase().starts_with(&needle_lower) {
                    return true;
                }
            }
            _ => {
                if val.to_ascii_lowercase().contains(&needle_lower) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn matches_text_filter(value: &str, filter_expr: &str) -> bool {
    let f = filter_expr.trim();
    if f.is_empty() {
        return true;
    }
    if value.is_empty() {
        return false;
    }
    if f.contains('*') {
        compile_wildcard_regex(f, "full_log")
            .map(|re| re.is_match(value))
            .unwrap_or(false)
    } else {
        value.to_ascii_lowercase().contains(&f.to_ascii_lowercase())
    }
}

pub fn evaluate_exclusions(
    raw_alert: &Value,
    rules: &[ExclusionRule],
    resolved_tenant: &str,
) -> ExclusionEvaluation {
    let active_rules: Vec<&ExclusionRule> = rules
        .iter()
        .filter(|r| r.enabled && !r.pattern.is_empty())
        .collect();
    if active_rules.is_empty() {
        return ExclusionEvaluation {
            excluded: false,
            rule_id: String::new(),
            rule_label: String::new(),
        };
    }

    let raw_tenant = if !resolved_tenant.trim().is_empty() {
        resolved_tenant
    } else {
        json_str(raw_alert, &["agent", "labels", "tenant"]).unwrap_or("")
    };
    let alert_tenant = normalize_tenant_scope(raw_tenant);

    let mut by_target: HashMap<String, Vec<String>> = HashMap::new();
    let mut get_targets = |target: &str| -> Vec<String> {
        if let Some(cached) = by_target.get(target) {
            return cached.clone();
        }
        let list: Vec<String> = match target {
            "path" => extract_path_candidates(raw_alert),
            "filename" => extract_filename_candidates(raw_alert),
            "rule_description" => json_str(raw_alert, &["rule", "description"])
                .filter(|s| !s.is_empty())
                .map(|s| vec![s.to_owned()])
                .unwrap_or_default(),
            "rule_id" => json_scalar_string(raw_alert, &["rule", "id"])
                .filter(|s| !s.is_empty())
                .map(|s| vec![s])
                .unwrap_or_default(),
            "http_status" => {
                let st = extract_http_status(raw_alert);
                if st.is_empty() { vec![] } else { vec![st] }
            }
            "src_ip" => {
                let ip = extract_src_ip(raw_alert);
                if ip.is_empty() { vec![] } else { vec![ip] }
            }
            "agent_name" => json_str(raw_alert, &["agent", "name"])
                .filter(|s| !s.is_empty())
                .map(|s| vec![s.to_owned()])
                .unwrap_or_default(),
            "user_agent" => {
                let ua = extract_user_agent(raw_alert);
                if ua.is_empty() { vec![] } else { vec![ua] }
            }
            "referer" => {
                let r = extract_referer(raw_alert);
                if r.is_empty() { vec![] } else { vec![r] }
            }
            _ => {
                let mut v = Vec::new();
                if let Some(fl) = json_str(raw_alert, &["full_log"])
                    && !fl.is_empty()
                {
                    v.push(fl.to_owned());
                }
                if let Some(rd) = json_str(raw_alert, &["rule", "description"])
                    && !rd.is_empty()
                {
                    v.push(rd.to_owned());
                }
                let ua = extract_user_agent(raw_alert);
                if !ua.is_empty() {
                    v.push(ua);
                }
                if let Some(u) = json_str(raw_alert, &["data", "url"])
                    && !u.is_empty()
                {
                    v.push(u.to_owned());
                }
                v
            }
        };
        by_target.insert(target.to_owned(), list.clone());
        list
    };

    for rule in active_rules {
        let rule_tenant = normalize_tenant_scope(&rule.tenant);
        if !rule_tenant.is_empty() && alert_tenant != rule_tenant {
            continue;
        }

        let targets = get_targets(&rule.target);
        if !matches_rule(&targets, rule) {
            continue;
        }

        if !rule.rule_ids.is_empty() {
            let alert_rule_id = json_scalar_string(raw_alert, &["rule", "id"])
                .unwrap_or_default()
                .trim()
                .to_owned();
            if alert_rule_id.is_empty() || !rule.rule_ids.contains(&alert_rule_id) {
                continue;
            }
        }
        if !rule.http_statuses.is_empty() {
            let st = extract_http_status(raw_alert);
            if st.is_empty() || !rule.http_statuses.contains(&st) {
                continue;
            }
        }
        if !rule.src_ips.is_empty() {
            let ip = extract_src_ip(raw_alert);
            if ip.is_empty() {
                continue;
            }
            let ip_matched = rule.src_ips.iter().any(|pat| {
                if pat.contains('*') {
                    compile_wildcard_regex(pat, "src_ip")
                        .map(|re| re.is_match(&ip))
                        .unwrap_or(false)
                } else {
                    ip.eq_ignore_ascii_case(pat)
                }
            });
            if !ip_matched {
                continue;
            }
        }
        if !rule.user_agent.is_empty()
            && !matches_text_filter(&extract_user_agent(raw_alert), &rule.user_agent)
        {
            continue;
        }
        if !rule.referer.is_empty()
            && !matches_text_filter(&extract_referer(raw_alert), &rule.referer)
        {
            continue;
        }

        return ExclusionEvaluation {
            excluded: true,
            rule_id: rule.id.clone(),
            rule_label: rule.pattern.clone(),
        };
    }

    ExclusionEvaluation {
        excluded: false,
        rule_id: String::new(),
        rule_label: String::new(),
    }
}

pub fn exclusion_dedup_key(r: &ExclusionRule) -> String {
    let mut rule_ids = r.rule_ids.clone();
    rule_ids.sort();
    let mut statuses = r.http_statuses.clone();
    statuses.sort();
    let mut ips = r.src_ips.clone();
    ips.sort();
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        normalize_tenant_scope(&r.tenant),
        r.target,
        r.mode,
        r.pattern.trim().to_ascii_lowercase(),
        rule_ids.join(","),
        statuses.join(","),
        ips.join(","),
        r.user_agent.trim().to_ascii_lowercase(),
        r.referer.trim().to_ascii_lowercase(),
    )
}
