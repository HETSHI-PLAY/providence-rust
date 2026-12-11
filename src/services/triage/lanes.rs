use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::services::exclusions::{
    evaluate_exclusions, extract_alert_timestamp, extract_http_status, extract_path_candidates,
    extract_response_bytes, extract_src_ip, extract_user_agent, json_scalar_string, json_str,
    normalize_path,
};
use crate::services::ollama_client::severity_label;
use crate::services::triage::grouping::{make_group_id, recompute_group_metadata, resolve_tenant};
use crate::services::triage::models::{
    AgentRef, AlertWrapper, CandidateBucket, CandidateSample, DivertedGroupEntry,
    ExcludedAlertEntry, ExclusionRule, LaneRoutingConfig, MAX_DIVERTED_SAMPLE_ALERTS,
    TriageBuckets, TriageGroup, now_ms, parse_iso_ms, random_hex,
};

const TWENTY_FOUR_HOURS_MS: i64 = 24 * 60 * 60 * 1000;
const MAX_UNIQUE_VALUES_PER_GROUP: usize = 10;
const MAX_SAMPLES_PER_LANE_GROUP: usize = 5;
const MAX_DPKG_SAME_HOUR: usize = 25;

static RE_DPKG_INSTALLED: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"\bstatus\s+installed\s+([^\s:]+)(?::\S+)?\s+(\S+)")
        .case_insensitive(true)
        .build()
        .unwrap()
});

static RE_DPKG_ACTION: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"\b(?:upgrade|install)\s+([^\s:]+)(?::\S+)?\s+\S+\s+(\S+)")
        .case_insensitive(true)
        .build()
        .unwrap()
});

static RE_CVE_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"\bCVE-\d{4}-\d{4,7}\b")
        .case_insensitive(true)
        .build()
        .unwrap()
});

pub struct LaneRouteOptions<'a> {
    pub skip_seen: bool,
    pub tenant_filter: &'a str,
    pub seen_ids: Option<HashSet<String>>,
    pub excluded_ids: Option<&'a BTreeMap<String, ExcludedAlertEntry>>,
    pub tenant_mapping: &'a BTreeMap<String, String>,
    pub known_tenants: &'a [String],
    pub exclusion_rules: &'a [ExclusionRule],
    pub lane_cfg: &'a LaneRoutingConfig,
    pub existing_lane4_ips: &'a BTreeMap<String, i64>,
    pub existing_host_dpkg: &'a BTreeMap<String, Vec<String>>,
    pub now_ms_val: i64,
}

#[derive(Debug, Clone, Default)]
pub struct LaneRouteOutput {
    pub already_seen_count: usize,
    pub excluded_count: usize,
    pub by_tenant_buckets: TriageBuckets,
    pub newly_excluded: Vec<(String, ExcludedAlertEntry)>,
    pub diverted_vuln: Vec<DivertedGroupEntry>,
    pub diverted_health: Vec<DivertedGroupEntry>,
    pub batch_lane4_ips: BTreeMap<String, i64>,
    pub batch_dpkg_by_hour: BTreeMap<String, Vec<String>>,
    pub daily_alerts_by_lane: BTreeMap<String, BTreeMap<String, usize>>,
    pub daily_groups_by_lane: BTreeMap<String, BTreeMap<String, usize>>,
    pub daily_noise_filtered: BTreeMap<String, usize>,
    pub candidate_days: HashMap<String, String>,
}

pub fn format_tz_buckets(ms: i64, tz_offset_min: i32) -> (String, String, String, String) {
    let clamped_min = tz_offset_min.clamp(-720, 840);
    let shifted_ms = ms.saturating_add((clamped_min as i64) * 60_000);
    let ts_str = jiff::Timestamp::from_millisecond(shifted_ms)
        .unwrap_or_else(|_| jiff::Timestamp::now())
        .to_string();

    // `jiff::Timestamp::to_string()` starts with `YYYY-MM-DDTHH:MM:SS`
    let core = ts_str.get(0..19).unwrap_or("1970-01-01T00:00:00");
    let day = core.get(0..10).unwrap_or("1970-01-01").to_owned();
    let hour = core.get(0..13).unwrap_or("1970-01-01T00").to_owned();
    let min: u32 = core.get(14..16).and_then(|s| s.parse().ok()).unwrap_or(0);
    let bucket_min = (min / 15) * 15;
    let bucket_15m = format!("{hour}:{bucket_min:02}");

    let offset_suffix = if clamped_min == 0 {
        "Z".to_owned()
    } else {
        let sign = if clamped_min >= 0 { '+' } else { '-' };
        let abs_m = clamped_min.abs();
        format!("{sign}{:02}:{:02}", abs_m / 60, abs_m % 60)
    };
    let iso_offset = format!("{core}{offset_suffix}");
    (day, hour, bucket_15m, iso_offset)
}

fn rule_in_list(rule_id: &str, list: &[String]) -> bool {
    let rid = rule_id.trim();
    !rid.is_empty() && list.iter().any(|item| item.trim().eq_ignore_ascii_case(rid))
}

/// Assigns every level 7+ alert to exactly one lane in deterministic priority order.
pub fn classify_lane(rule_id: &str, rule_level: i64, cfg: &LaneRoutingConfig) -> &'static str {
    if rule_in_list(rule_id, &cfg.divert_vuln_rule_ids) {
        return "diverted_a";
    }
    if rule_in_list(rule_id, &cfg.divert_agent_health_rule_ids) {
        return "diverted_b";
    }
    if rule_level >= 12 {
        return "lane_1";
    }
    if rule_in_list(rule_id, &cfg.lane2_web_volume_rule_ids) {
        return "lane_2";
    }
    if rule_in_list(rule_id, &cfg.lane3_host_context_rule_ids) {
        return "lane_3";
    }
    // Includes explicit `lane4_attack_rule_ids` and all remaining unregistered medium rules.
    "lane_4"
}

pub fn extract_dpkg_package(raw: &Value) -> Option<String> {
    if let Some(pkg) = json_scalar_string(raw, &["data", "dpkg_package"])
        .or_else(|| json_scalar_string(raw, &["data", "package"]))
    {
        let pkg_name = pkg
            .split(':')
            .next()
            .unwrap_or(&pkg)
            .trim()
            .to_owned();
        if !pkg_name.is_empty() {
            if let Some(ver) = json_scalar_string(raw, &["data", "version"])
                .filter(|v| !v.trim().is_empty())
            {
                return Some(format!("{pkg_name} {}", ver.trim()));
            }
            return Some(pkg_name);
        }
    }

    let full_log = json_str(raw, &["full_log"]).unwrap_or("").trim();
    if let Some(caps) = RE_DPKG_INSTALLED
        .captures(full_log)
        .or_else(|| RE_DPKG_ACTION.captures(full_log))
        && let (Some(pkg), Some(ver)) = (caps.get(1), caps.get(2))
    {
        let p = pkg.as_str().trim();
        let v = ver.as_str().trim();
        if !p.is_empty() && !v.is_empty() && v != "<none>" {
            return Some(format!("{p} {v}"));
        }
    }

    if !full_log.is_empty() {
        return Some(full_log.chars().take(120).collect());
    }
    None
}

fn push_unique_capped(target: &mut Vec<String>, val: Option<String>, cap: usize) {
    if target.len() >= cap {
        return;
    }
    let Some(raw) = val else { return };
    let clean: String = raw.trim().chars().take(180).collect();
    if !clean.is_empty() && !target.contains(&clean) {
        target.push(clean);
    }
}

pub fn extract_unique_context_values(raw: &Value, lane: &str) -> Vec<String> {
    let mut vals = Vec::new();
    match lane {
        "diverted_a" => {
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "vulnerability", "cve"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "vulnerability", "package", "name"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            if let Some(desc) = json_str(raw, &["rule", "description"])
                && let Some(m) = RE_CVE_TOKEN.find(desc)
            {
                push_unique_capped(
                    &mut vals,
                    Some(m.as_str().to_ascii_uppercase()),
                    MAX_UNIQUE_VALUES_PER_GROUP,
                );
            }
        }
        "lane_3" => {
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["syscheck", "path"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "win", "eventdata", "targetFilename"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "file"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "dstuser"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "srcuser"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "win", "eventdata", "targetUserName"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
        }
        _ => {
            if let Some(p) = extract_path_candidates(raw).into_iter().next() {
                push_unique_capped(&mut vals, Some(p), MAX_UNIQUE_VALUES_PER_GROUP);
            }
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["syscheck", "path"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "dstuser"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "srcuser"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
            push_unique_capped(
                &mut vals,
                json_scalar_string(raw, &["data", "win", "eventdata", "targetUserName"]),
                MAX_UNIQUE_VALUES_PER_GROUP,
            );
        }
    }
    vals
}

struct PreparedHit<'a> {
    hit: &'a AlertWrapper,
    tenant: String,
    agent_id: String,
    agent_name: String,
    rule_id: String,
    rule_level: i64,
    rule_desc: String,
    src_ip: String,
    ts_ms: i64,
    ts_iso: String,
    day: String,
    hour: String,
    bucket_15m: String,
    lane: &'static str,
}

#[allow(clippy::too_many_arguments)]
fn record_diverted_hit(
    map: &mut BTreeMap<String, (DivertedGroupEntry, String)>,
    key: String,
    lane: &str,
    tenant: &str,
    agent: &str,
    bucket_label: String,
    day: &str,
    prep: &PreparedHit<'_>,
) {
    let raw = &prep.hit.raw_wazuh_alert;
    let (entry, _) = map.entry(key.clone()).or_insert_with(|| {
        (
            DivertedGroupEntry {
                key,
                lane: lane.to_owned(),
                tenant: tenant.to_owned(),
                agent: agent.to_owned(),
                bucket_label,
                rule_counts: BTreeMap::new(),
                rule_descriptions: Vec::new(),
                alert_count: 0,
                max_rule_level: prep.rule_level,
                first_seen: None,
                last_seen: None,
                unique_values: Vec::new(),
                sample_count: 0,
                sample_alerts: Vec::new(),
            },
            day.to_owned(),
        )
    });

    entry.alert_count += 1;
    entry.max_rule_level = entry.max_rule_level.max(prep.rule_level);
    *entry.rule_counts.entry(prep.rule_id.clone()).or_insert(0) += 1;
    if !prep.rule_desc.is_empty()
        && !entry.rule_descriptions.contains(&prep.rule_desc)
        && entry.rule_descriptions.len() < 10
    {
        entry.rule_descriptions.push(prep.rule_desc.clone());
    }
    if entry
        .first_seen
        .as_ref()
        .is_none_or(|cur| prep.ts_iso < *cur)
    {
        entry.first_seen = Some(prep.ts_iso.clone());
    }
    if entry
        .last_seen
        .as_ref()
        .is_none_or(|cur| prep.ts_iso > *cur)
    {
        entry.last_seen = Some(prep.ts_iso.clone());
    }
    for v in extract_unique_context_values(raw, lane) {
        push_unique_capped(&mut entry.unique_values, Some(v), MAX_UNIQUE_VALUES_PER_GROUP);
    }
    if entry.sample_alerts.len() < MAX_DIVERTED_SAMPLE_ALERTS
        && !entry
            .sample_alerts
            .iter()
            .any(|a| a.alert_id == prep.hit.alert_id)
    {
        entry.sample_alerts.push(prep.hit.clone());
        entry.sample_count = entry.sample_alerts.len();
    }
}

pub fn route_and_aggregate_lanes(hits: &[AlertWrapper], opts: LaneRouteOptions<'_>) -> LaneRouteOutput {
    let mut out = LaneRouteOutput::default();
    let seen_ref = opts.seen_ids.as_ref();
    let tz_min = opts.lane_cfg.tz_offset_minutes;
    let tf = opts.tenant_filter.trim();

    let mut prepared = Vec::new();
    for hit in hits {
        let aid = &hit.alert_id;
        if opts.skip_seen
            && (seen_ref.is_some_and(|s| s.contains(aid))
                || opts.excluded_ids.is_some_and(|m| m.contains_key(aid)))
        {
            out.already_seen_count += 1;
            continue;
        }
        let raw = &hit.raw_wazuh_alert;
        let tenant = resolve_tenant(raw, opts.tenant_mapping, opts.known_tenants);
        if !tf.is_empty() && !tenant.eq_ignore_ascii_case(tf) {
            continue;
        }

        let rule_id = json_scalar_string(raw, &["rule", "id"])
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        let rule_level = raw
            .get("rule")
            .and_then(|r| r.get("level"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let rule_desc = json_str(raw, &["rule", "description"])
            .filter(|s| !s.is_empty())
            .unwrap_or("Security Alert")
            .to_owned();
        let agent_id = json_scalar_string(raw, &["agent", "id"]).unwrap_or_default();
        let agent_name = json_str(raw, &["agent", "name"])
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown-agent")
            .to_owned();
        let src_ip = extract_src_ip(raw);
        let ts_ms = extract_alert_timestamp(raw)
            .as_deref()
            .and_then(parse_iso_ms)
            .unwrap_or(opts.now_ms_val);
        let (day, hour, bucket_15m, iso_offset) = format_tz_buckets(ts_ms, tz_min);

        // Pass 0: extract dpkg packages BEFORE noise filtering so Jalur 3 always receives host package updates.
        if rule_in_list(&rule_id, &opts.lane_cfg.dpkg_rule_ids)
            && let Some(pkg_str) = extract_dpkg_package(raw)
        {
            let dpkg_key = format!(
                "{}|{}|{}",
                tenant.to_ascii_lowercase(),
                agent_name.to_ascii_lowercase(),
                hour
            );
            let pkg_list = out.batch_dpkg_by_hour.entry(dpkg_key).or_default();
            if !pkg_list.contains(&pkg_str) {
                pkg_list.push(pkg_str);
            }
        }

        let lane = classify_lane(&rule_id, rule_level, opts.lane_cfg);
        prepared.push(PreparedHit {
            hit,
            tenant,
            agent_id,
            agent_name,
            rule_id,
            rule_level,
            rule_desc,
            src_ip,
            ts_ms,
            ts_iso: iso_offset,
            day,
            hour,
            bucket_15m,
            lane,
        });
    }

    let mut diverted_a_map: BTreeMap<String, (DivertedGroupEntry, String)> = BTreeMap::new();
    let mut diverted_b_map: BTreeMap<String, (DivertedGroupEntry, String)> = BTreeMap::new();
    let mut cand_hour_map: HashMap<String, String> = HashMap::new();
    let mut cand_lane_map: HashMap<String, String> = HashMap::new();

    for prep in &prepared {
        let raw = &prep.hit.raw_wazuh_alert;
        *out.daily_alerts_by_lane
            .entry(prep.day.clone())
            .or_default()
            .entry(prep.lane.to_owned())
            .or_insert(0) += 1;

        match prep.lane {
            "diverted_a" => {
                let key = format!(
                    "{}|{}|{}",
                    prep.tenant.to_ascii_lowercase(),
                    prep.agent_name,
                    prep.day
                );
                record_diverted_hit(
                    &mut diverted_a_map,
                    key,
                    "diverted_a",
                    &prep.tenant,
                    &prep.agent_name,
                    prep.day.clone(),
                    &prep.day,
                    prep,
                );
                continue;
            }
            "diverted_b" => {
                let key = format!(
                    "{}|{}|{}",
                    prep.tenant.to_ascii_lowercase(),
                    prep.agent_name,
                    prep.hour
                );
                record_diverted_hit(
                    &mut diverted_b_map,
                    key,
                    "diverted_b",
                    &prep.tenant,
                    &prep.agent_name,
                    prep.hour.clone(),
                    &prep.day,
                    prep,
                );
                continue;
            }
            "lane_2" | "lane_3" | "lane_4" => {
                let official_noise =
                    rule_in_list(&prep.rule_id, &opts.lane_cfg.official_noise_rule_ids);
                if official_noise {
                    out.excluded_count += 1;
                    *out.daily_noise_filtered.entry(prep.day.clone()).or_insert(0) += 1;
                    out.newly_excluded.push((
                        prep.hit.alert_id.clone(),
                        ExcludedAlertEntry {
                            rule_id: "lane-official-noise".into(),
                            rule_label: format!(
                                "Rule {} ({}) — Noise Resmi",
                                prep.rule_id, prep.rule_desc
                            ),
                            at: Some(prep.ts_iso.clone()),
                        },
                    ));
                    continue;
                }
                let ex = evaluate_exclusions(raw, opts.exclusion_rules, &prep.tenant);
                if ex.excluded {
                    out.excluded_count += 1;
                    *out.daily_noise_filtered.entry(prep.day.clone()).or_insert(0) += 1;
                    out.newly_excluded.push((
                        prep.hit.alert_id.clone(),
                        ExcludedAlertEntry {
                            rule_id: ex.rule_id,
                            rule_label: ex.rule_label,
                            at: Some(prep.ts_iso.clone()),
                        },
                    ));
                    continue;
                }
            }
            // Jalur 1 (level >= 12) is NEVER filtered by noise/exclusions.
            _ => {}
        }

        let ip_part = if prep.src_ip.is_empty() {
            "none".to_owned()
        } else {
            prep.src_ip.clone()
        };
        let group_key = match prep.lane {
            "lane_1" => format!(
                "{}|{}|{}|{}|{}",
                prep.tenant.to_ascii_lowercase(),
                prep.rule_id,
                prep.agent_name,
                ip_part,
                prep.bucket_15m
            ),
            "lane_2" => format!(
                "{}|{}|{}|{}",
                prep.tenant.to_ascii_lowercase(),
                ip_part,
                prep.agent_name,
                prep.hour
            ),
            "lane_3" => format!(
                "{}|{}|{}",
                prep.tenant.to_ascii_lowercase(),
                prep.agent_name,
                prep.hour
            ),
            _ => format!(
                "{}|{}|{}|{}|{}",
                prep.tenant.to_ascii_lowercase(),
                prep.rule_id,
                prep.agent_name,
                ip_part,
                prep.hour
            ),
        };

        if prep.lane == "lane_4" && !prep.src_ip.is_empty() {
            let ip_key = format!("{}|{}", prep.tenant.to_ascii_lowercase(), prep.src_ip);
            let cur = out.batch_lane4_ips.entry(ip_key).or_insert(prep.ts_ms);
            if prep.ts_ms > *cur {
                *cur = prep.ts_ms;
            }
        }

        let first_path = extract_path_candidates(raw).into_iter().next().unwrap_or_default();
        let norm_path = normalize_path(&first_path);
        let http_status = extract_http_status(raw);
        let ua = extract_user_agent(raw);

        let tenant_map = out.by_tenant_buckets.entry(prep.tenant.clone()).or_default();
        let next_idx = tenant_map.len() + 1;
        let cand = tenant_map.entry(group_key.clone()).or_insert_with(|| CandidateBucket {
            candidate_id: format!("cand_{next_idx}_{}", random_hex(2)),
            tenant: prep.tenant.clone(),
            rule_id: prep.rule_id.clone(),
            rule_desc: prep.rule_desc.clone(),
            rule_groups: Vec::new(),
            decoders: Vec::new(),
            locations: Vec::new(),
            response_bytes: Vec::new(),
            first_seen: Some(prep.ts_iso.clone()),
            last_seen: Some(prep.ts_iso.clone()),
            first_seen_ms: Some(prep.ts_ms),
            last_seen_ms: Some(prep.ts_ms),
            mitre: raw.get("rule").and_then(|r| r.get("mitre")).cloned(),
            max_rule_level: prep.rule_level,
            normalized_path: norm_path.clone(),
            http_statuses: BTreeMap::new(),
            agents: Vec::new(),
            source_ips: Vec::new(),
            alerts: Vec::new(),
            samples: Vec::new(),
            ip_intel: Vec::new(),
            pre_score: None,
            pre_score_route: None,
            score_signals: Vec::new(),
            lane: Some(prep.lane.to_owned()),
            lane_group_key: Some(group_key.clone()),
            rule_counts: BTreeMap::new(),
            unique_values: Vec::new(),
            dpkg_same_hour: Vec::new(),
            ip_also_in_lane4: false,
            misp_match: false,
            misp_details: Vec::new(),
            agent_keys: HashSet::new(),
            ip_keys: HashSet::new(),
            sample_keys: HashSet::new(),
        });

        out.candidate_days
            .entry(cand.candidate_id.clone())
            .or_insert_with(|| prep.day.clone());
        cand_hour_map
            .entry(cand.candidate_id.clone())
            .or_insert_with(|| prep.hour.clone());
        cand_lane_map
            .entry(cand.candidate_id.clone())
            .or_insert_with(|| prep.lane.to_owned());

        cand.max_rule_level = cand.max_rule_level.max(prep.rule_level);
        *cand.rule_counts.entry(prep.rule_id.clone()).or_insert(0) += 1;

        if cand.first_seen_ms.is_none_or(|cur| prep.ts_ms < cur) {
            cand.first_seen_ms = Some(prep.ts_ms);
            cand.first_seen = Some(prep.ts_iso.clone());
        }
        if cand.last_seen_ms.is_none_or(|cur| prep.ts_ms > cur) {
            cand.last_seen_ms = Some(prep.ts_ms);
            cand.last_seen = Some(prep.ts_iso.clone());
        }

        if let Some(arr) = raw
            .get("rule")
            .and_then(|r| r.get("groups"))
            .and_then(Value::as_array)
        {
            for g in arr {
                if let Some(s) = g.as_str().map(str::trim)
                    && !s.is_empty()
                    && !cand.rule_groups.contains(&s.to_owned())
                {
                    cand.rule_groups.push(s.to_owned());
                }
            }
        }
        if let Some(dec) = json_str(raw, &["decoder", "name"]).map(str::trim)
            && !dec.is_empty()
            && !cand.decoders.contains(&dec.to_owned())
        {
            cand.decoders.push(dec.to_owned());
        }
        if let Some(loc) = json_str(raw, &["location"]).map(str::trim)
            && !loc.is_empty()
            && !cand.locations.contains(&loc.to_owned())
        {
            cand.locations.push(loc.to_owned());
        }
        if let Some(bytes) = extract_response_bytes(raw)
            && !cand.response_bytes.contains(&bytes)
            && cand.response_bytes.len() < 10
        {
            cand.response_bytes.push(bytes);
        }
        if !http_status.is_empty() {
            *cand.http_statuses.entry(http_status.clone()).or_insert(0) += 1;
        }
        let ag_key = format!("{}|{}", prep.agent_id, prep.agent_name);
        if cand.agent_keys.insert(ag_key) {
            cand.agents.push(AgentRef {
                id: prep.agent_id.clone(),
                name: prep.agent_name.clone(),
            });
        }
        if !prep.src_ip.is_empty() && cand.ip_keys.insert(prep.src_ip.clone()) {
            cand.source_ips.push(prep.src_ip.clone());
        }
        for val in extract_unique_context_values(raw, prep.lane) {
            push_unique_capped(&mut cand.unique_values, Some(val), MAX_UNIQUE_VALUES_PER_GROUP);
        }

        cand.alerts.push(prep.hit.clone());

        let sample_key = format!("{first_path}|{http_status}|{ua}|{}", cand.samples.len());
        if cand.samples.len() < MAX_SAMPLES_PER_LANE_GROUP && cand.sample_keys.insert(sample_key) {
            cand.samples.push(CandidateSample {
                url: first_path,
                http_status: (!http_status.is_empty()).then_some(http_status),
                user_agent: ua,
                full_log: json_str(raw, &["full_log"])
                    .unwrap_or("")
                    .chars()
                    .take(300)
                    .collect(),
            });
        }
    }

    // Pass 2: cross-lane 24h IP correlation (Jalur 2 <- Jalur 4) and same-hour dpkg host correlation (Jalur 3).
    let mut merged_lane4_ips = opts.existing_lane4_ips.clone();
    for (k, ts) in &out.batch_lane4_ips {
        let cur = merged_lane4_ips.entry(k.clone()).or_insert(*ts);
        if *ts > *cur {
            *cur = *ts;
        }
    }

    for tenant_map in out.by_tenant_buckets.values_mut() {
        for cand in tenant_map.values_mut() {
            let lane = cand.lane.as_deref().unwrap_or("");
            if let Some(day) = out.candidate_days.get(&cand.candidate_id) {
                *out.daily_groups_by_lane
                    .entry(day.clone())
                    .or_default()
                    .entry(lane.to_owned())
                    .or_insert(0) += 1;
            }
            if lane == "lane_2" {
                let t_low = cand.tenant.to_ascii_lowercase();
                let ref_ms = cand.last_seen_ms.unwrap_or(opts.now_ms_val);
                let in_lane4 = cand.source_ips.iter().any(|ip| {
                    let k = format!("{t_low}|{ip}");
                    merged_lane4_ips
                        .get(&k)
                        .is_some_and(|seen_ms| (ref_ms - *seen_ms).abs() <= TWENTY_FOUR_HOURS_MS)
                });
                cand.ip_also_in_lane4 = in_lane4;
            } else if lane == "lane_3"
                && let Some(hour) = cand_hour_map.get(&cand.candidate_id)
            {
                let t_low = cand.tenant.to_ascii_lowercase();
                let mut pkgs = BTreeSet::new();
                for ag in &cand.agents {
                    let dk = format!("{t_low}|{}|{hour}", ag.name.to_ascii_lowercase());
                    if let Some(list) = opts.existing_host_dpkg.get(&dk) {
                        pkgs.extend(list.iter().cloned());
                    }
                    if let Some(list) = out.batch_dpkg_by_hour.get(&dk) {
                        pkgs.extend(list.iter().cloned());
                    }
                }
                cand.dpkg_same_hour = pkgs.into_iter().take(MAX_DPKG_SAME_HOUR).collect();
            }
        }
    }

    for (entry, day) in diverted_a_map.into_values() {
        *out.daily_groups_by_lane
            .entry(day)
            .or_default()
            .entry("diverted_a".to_owned())
            .or_insert(0) += 1;
        out.diverted_vuln.push(entry);
    }
    for (entry, day) in diverted_b_map.into_values() {
        *out.daily_groups_by_lane
            .entry(day)
            .or_default()
            .entry("diverted_b".to_owned())
            .or_insert(0) += 1;
        out.diverted_health.push(entry);
    }

    out
}

pub fn build_lane_auto_pass_group(cand: &CandidateBucket, trigger_desc: &str) -> TriageGroup {
    let default_key = cand
        .lane_group_key
        .clone()
        .unwrap_or_else(|| format!("{}-{}", cand.tenant, cand.rule_id));
    let mut notes = Vec::new();
    if cand.ip_also_in_lane4 {
        notes.push("IP ini juga aktif di Jalur 4 dalam 24 jam".to_owned());
    }
    if !cand.dpkg_same_hour.is_empty() {
        notes.push(format!(
            "dpkg jam yang sama: {}",
            cand.dpkg_same_hour.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    let extra = if notes.is_empty() {
        String::new()
    } else {
        format!(" Korelasi: {}.", notes.join("; "))
    };
    let lane_label = match cand.lane.as_deref() {
        Some("lane_2") => "Jalur 2",
        Some("lane_3") => "Jalur 3",
        Some("lane_4") => "Jalur 4",
        Some("lane_1") => "Jalur 1",
        _ => "Rule Medium",
    };

    let mut group = TriageGroup {
        group_id: make_group_id(),
        verdict: "TRUE_POSITIVE".into(),
        unanalyzed: false,
        group_key: default_key,
        incident_title: format!("[Lolos Otomatis · {lane_label}] {}", cand.rule_desc),
        tenant_mapped: cand.tenant.clone(),
        max_rule_level: cand.max_rule_level,
        severity_label: severity_label(cand.max_rule_level).to_owned(),
        agents: Vec::new(),
        agent_name: String::new(),
        source_ips: Vec::new(),
        rule_ids: Vec::new(),
        alert_count: cand.alerts.len(),
        ai_reasoning: format!(
            "Lolos otomatis tanpa LLM pada {lane_label}: {trigger_desc}.{extra}"
        ),
        ai_model: "lane-router:auto-pass".into(),
        first_seen: cand.first_seen.clone(),
        last_seen: cand.last_seen.clone(),
        ip_intel: cand.ip_intel.clone(),
        pre_score: None,
        pre_score_route: Some("lane_auto_pass".into()),
        score_signals: Vec::new(),
        rules_version: None,
        lane: cand.lane.clone(),
        lane_group_key: cand.lane_group_key.clone(),
        rule_counts: cand.rule_counts.clone(),
        unique_values: cand.unique_values.clone(),
        dpkg_same_hour: cand.dpkg_same_hour.clone(),
        ip_also_in_lane4: cand.ip_also_in_lane4,
        misp_match: cand.misp_match,
        misp_details: cand.misp_details.clone(),
        alerts: cand.alerts.clone(),
    };
    recompute_group_metadata(&mut group);
    group
}

pub fn utc_day_fallback() -> String {
    let ts = jiff::Timestamp::from_millisecond(now_ms()).unwrap_or_else(|_| jiff::Timestamp::now());
    ts.to_string().chars().take(10).collect()
}
