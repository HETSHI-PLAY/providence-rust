use std::collections::{BTreeMap, HashMap, HashSet};

use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::services::exclusions::{
    derive_exclusion_rules_from_alerts, evaluate_exclusions, extract_alert_timestamp,
    extract_http_status, extract_path_candidates, extract_response_bytes, extract_src_ip,
    extract_user_agent, json_scalar_string, json_str, normalize_path, normalize_tenant_scope,
    sanitize_exclusion_rule_value,
};
use crate::services::ollama_client::severity_label;
use crate::services::triage::models::{
    AgentRef, AlertWrapper, AppError, CandidateBucket, CandidateSample, ExcludedAlertEntry,
    ExclusionRule, IpIntelSummary, QueueFilters, TriageBuckets, TriageGroup, UnanalyzedReason,
    VALID_VERDICTS, VerdictCounts, now_iso, parse_iso_ms, random_hex,
};

pub fn wildcard_to_regex(pattern: &str) -> Result<Regex, regex::Error> {
    let trimmed = pattern.trim();
    let mut escaped = String::with_capacity(trimmed.len() * 2);
    for ch in trimmed.chars() {
        match ch {
            '*' => escaped.push_str(".*"),
            '.' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    RegexBuilder::new(&format!("^{escaped}$"))
        .case_insensitive(true)
        .build()
}

pub fn resolve_tenant(
    raw_alert: &Value,
    tenant_mapping: &BTreeMap<String, String>,
    known_tenants: &[String],
) -> String {
    let direct_tenant = json_str(raw_alert, &["agent", "labels", "tenant"])
        .unwrap_or("")
        .trim()
        .to_owned();
    let group_label = json_str(raw_alert, &["agent", "labels", "group"])
        .unwrap_or("")
        .trim()
        .to_owned();
    let agent_name = json_str(raw_alert, &["agent", "name"])
        .unwrap_or("")
        .trim()
        .to_owned();

    let candidates: Vec<&str> = [
        direct_tenant.as_str(),
        group_label.as_str(),
        agent_name.as_str(),
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect();

    for (pattern, mapped_tenant) in tenant_mapping {
        let pat = pattern.trim();
        let target = mapped_tenant.trim();
        if pat.is_empty() || target.is_empty() {
            continue;
        }
        if pat.contains('*') {
            if let Ok(re) = wildcard_to_regex(pat)
                && candidates.iter().any(|c| re.is_match(c))
            {
                return target.to_owned();
            }
        } else {
            let pat_low = pat.to_ascii_lowercase();
            if candidates.iter().any(|c| {
                let c_low = c.to_ascii_lowercase();
                c_low == pat_low || c_low.contains(&pat_low)
            }) {
                return target.to_owned();
            }
        }
    }

    if !direct_tenant.is_empty() {
        return direct_tenant.to_ascii_lowercase();
    }

    let joined: String = candidates
        .join(" ")
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    for kt in known_tenants {
        let norm: String = kt
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        if !norm.is_empty() && joined.contains(&norm) {
            return kt.to_ascii_lowercase();
        }
    }

    if !group_label.is_empty() {
        return group_label.to_ascii_lowercase();
    }
    "unassigned".to_owned()
}

pub struct PreGroupOptions<'a> {
    pub skip_seen: bool,
    pub mutate_exclusions: bool,
    pub tenant_filter: &'a str,
    pub seen_ids: Option<HashSet<String>>,
    pub excluded_ids: Option<&'a BTreeMap<String, ExcludedAlertEntry>>,
    pub tenant_mapping: &'a BTreeMap<String, String>,
    pub known_tenants: &'a [String],
    pub exclusion_rules: &'a [ExclusionRule],
}

pub struct PreGroupOutput {
    pub already_seen_count: usize,
    pub excluded_count: usize,
    pub by_tenant_buckets: TriageBuckets,
    pub newly_excluded: Vec<(String, ExcludedAlertEntry)>,
}

pub fn pre_group_by_tenant(hits: &[AlertWrapper], opts: PreGroupOptions<'_>) -> PreGroupOutput {
    let tenant_filter = opts.tenant_filter.trim().to_ascii_lowercase();
    let mut already_seen_count = 0usize;
    let mut excluded_count = 0usize;
    let mut by_tenant_buckets: TriageBuckets = BTreeMap::new();
    let mut newly_excluded = Vec::new();

    for hit in hits {
        let id = &hit.alert_id;
        if opts.skip_seen {
            let is_seen = opts.seen_ids.as_ref().is_some_and(|s| s.contains(id));
            let is_excl = opts
                .excluded_ids
                .is_some_and(|m| m.contains_key(id.as_str()));
            if is_seen || is_excl {
                already_seen_count += 1;
                continue;
            }
        }

        let raw = &hit.raw_wazuh_alert;
        let tenant = resolve_tenant(raw, opts.tenant_mapping, opts.known_tenants);
        if !tenant_filter.is_empty() && tenant.to_ascii_lowercase() != tenant_filter {
            continue;
        }

        let ex = evaluate_exclusions(raw, opts.exclusion_rules, &tenant);
        if ex.excluded {
            if opts.mutate_exclusions {
                newly_excluded.push((
                    id.clone(),
                    ExcludedAlertEntry {
                        rule_id: ex.rule_id,
                        rule_label: ex.rule_label,
                        at: Some(now_iso()),
                    },
                ));
            }
            excluded_count += 1;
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
        let src_ip = {
            let ip = extract_src_ip(raw);
            if ip.is_empty() { "none".into() } else { ip }
        };
        let path_cands = extract_path_candidates(raw);
        let first_path = path_cands.first().map(String::as_str).unwrap_or("");
        let norm_path = {
            let np = normalize_path(first_path);
            if np.is_empty() { "none".into() } else { np }
        };
        let http_status = extract_http_status(raw);
        let ua = extract_user_agent(raw);

        let bucket_key = format!("{tenant}|{rule_id}|{norm_path}");
        let tenant_map = by_tenant_buckets.entry(tenant.clone()).or_default();
        let next_idx = tenant_map.len() + 1;

        let cand = tenant_map.entry(bucket_key).or_insert_with(|| CandidateBucket {
            candidate_id: format!("cand_{next_idx}_{}", random_hex(2)),
            tenant: tenant.clone(),
            rule_id: rule_id.clone(),
            rule_desc: rule_desc.clone(),
            rule_groups: Vec::new(),
            decoders: Vec::new(),
            locations: Vec::new(),
            response_bytes: Vec::new(),
            first_seen: None,
            last_seen: None,
            first_seen_ms: None,
            last_seen_ms: None,
            mitre: raw.get("rule").and_then(|r| r.get("mitre")).cloned(),
            max_rule_level: rule_level,
            normalized_path: if norm_path == "none" {
                String::new()
            } else {
                norm_path.clone()
            },
            http_statuses: BTreeMap::new(),
            agents: Vec::new(),
            source_ips: Vec::new(),
            alerts: Vec::new(),
            samples: Vec::new(),
            ip_intel: Vec::new(),
            pre_score: None,
            pre_score_route: None,
            score_signals: Vec::new(),
            lane: None,
            lane_group_key: None,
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
            && cand.response_bytes.len() < 8
            && !cand.response_bytes.contains(&bytes)
        {
            cand.response_bytes.push(bytes);
        }
        if let Some(ts) = extract_alert_timestamp(raw) {
            let ts_ms = parse_iso_ms(&ts).unwrap_or(0);
            if cand.first_seen_ms.is_none_or(|prev| ts_ms < prev) {
                cand.first_seen_ms = Some(ts_ms);
                cand.first_seen = Some(ts.clone());
            }
            if cand.last_seen_ms.is_none_or(|prev| ts_ms > prev) {
                cand.last_seen_ms = Some(ts_ms);
                cand.last_seen = Some(ts);
            }
        }

        if rule_level > cand.max_rule_level {
            cand.max_rule_level = rule_level;
        }
        if !http_status.is_empty() {
            *cand.http_statuses.entry(http_status.clone()).or_insert(0) += 1;
        }
        let ag_key = format!("{agent_id}|{agent_name}");
        if cand.agent_keys.insert(ag_key) {
            cand.agents.push(AgentRef {
                id: agent_id,
                name: agent_name,
            });
        }
        if src_ip != "none" && cand.ip_keys.insert(src_ip.clone()) {
            cand.source_ips.push(src_ip);
        }
        cand.alerts.push(hit.clone());

        let sample_url = first_path.to_owned();
        let sample_key = format!("{sample_url}|{http_status}|{ua}");
        if cand.samples.len() < 3 && cand.sample_keys.insert(sample_key) {
            cand.samples.push(CandidateSample {
                url: sample_url,
                http_status: if http_status.is_empty() {
                    None
                } else {
                    Some(http_status)
                },
                user_agent: ua,
                full_log: json_str(raw, &["full_log"])
                    .unwrap_or("")
                    .chars()
                    .take(300)
                    .collect(),
            });
        }
    }

    PreGroupOutput {
        already_seen_count,
        excluded_count,
        by_tenant_buckets,
        newly_excluded,
    }
}

pub fn make_group_id() -> String {
    let date_part: String = now_iso()
        .chars()
        .take(10)
        .filter(|&c| c != '-')
        .collect();
    format!("grp-{date_part}-{}", random_hex(3))
}

pub fn recompute_group_metadata(group: &mut TriageGroup) {
    let mut agent_keys = HashSet::new();
    let mut agents = Vec::new();
    let mut ip_keys = HashSet::new();
    let mut source_ips = Vec::new();
    let mut rule_keys = HashSet::new();
    let mut rule_ids = Vec::new();
    let mut max_lvl = 0i64;
    let mut times: Vec<(i64, String)> = Vec::new();

    for item in &group.alerts {
        let raw = &item.raw_wazuh_alert;
        let ag_id = json_scalar_string(raw, &["agent", "id"]).unwrap_or_default();
        let ag_name = json_str(raw, &["agent", "name"])
            .unwrap_or("")
            .trim()
            .to_owned();
        if !ag_name.is_empty() {
            let key = format!("{ag_id}|{ag_name}");
            if agent_keys.insert(key) {
                agents.push(AgentRef {
                    id: ag_id,
                    name: ag_name,
                });
            }
        }
        let ip = extract_src_ip(raw);
        if !ip.is_empty() && ip_keys.insert(ip.clone()) {
            source_ips.push(ip);
        }
        let rid = json_scalar_string(raw, &["rule", "id"])
            .unwrap_or_default()
            .trim()
            .to_owned();
        if !rid.is_empty() && rule_keys.insert(rid.clone()) {
            rule_ids.push(rid);
        }
        let lvl = raw
            .get("rule")
            .and_then(|r| r.get("level"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if lvl > max_lvl {
            max_lvl = lvl;
        }
        if let Some(ts) = extract_alert_timestamp(raw) {
            let ms = parse_iso_ms(&ts).unwrap_or(0);
            times.push((ms, ts));
        }
    }

    group.agent_name = agents
        .iter()
        .map(|a| a.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    group.agents = agents;
    group.source_ips = source_ips.clone();
    group.ip_intel.retain(|entry| source_ips.iter().any(|ip| ip == &entry.ip));
    group.rule_ids = rule_ids;
    group.max_rule_level = max_lvl;
    group.severity_label = severity_label(max_lvl).to_owned();
    group.alert_count = group.alerts.len();

    if times.is_empty() {
        group.first_seen = None;
        group.last_seen = None;
    } else {
        times.sort_by_key(|(ms, _)| *ms);
        group.first_seen = Some(times.first().unwrap().1.clone());
        group.last_seen = Some(times.last().unwrap().1.clone());
    }
}

fn verdict_rank(verdict: &str) -> u8 {
    match verdict.trim().to_ascii_uppercase().as_str() {
        "TRUE_POSITIVE" => 3,
        "NEEDS_REVIEW" => 2,
        "FALSE_POSITIVE" => 1,
        _ => 0,
    }
}

fn operational_incident_family(group: &TriageGroup) -> Option<String> {
    if group.unanalyzed || group.agents.len() != 1 || group.alerts.is_empty() {
        return None;
    }
    let agent_key = group.agents[0].name.trim().to_ascii_lowercase();
    if agent_key.is_empty() {
        return None;
    }

    let is_agent_flooding = group.alerts.iter().all(|a| {
        let raw = &a.raw_wazuh_alert;
        let rid = json_scalar_string(raw, &["rule", "id"]).unwrap_or_default();
        let has_group = raw
            .get("rule")
            .and_then(|r| r.get("groups"))
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("agent_flooding")))
            });
        has_group || matches!(rid.trim(), "202" | "203" | "204" | "205")
    });
    if is_agent_flooding {
        return Some(format!("{}|agent_flooding|{agent_key}", group.tenant_mapped));
    }

    let is_agent_lifecycle = group.alerts.iter().all(|a| {
        let raw = &a.raw_wazuh_alert;
        let rid = json_scalar_string(raw, &["rule", "id"]).unwrap_or_default();
        let has_ossec = raw
            .get("rule")
            .and_then(|r| r.get("groups"))
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("ossec")))
            });
        has_ossec && matches!(rid.trim(), "503" | "504" | "506")
    });
    if is_agent_lifecycle {
        return Some(format!("{}|agent_lifecycle|{agent_key}", group.tenant_mapped));
    }

    None
}

fn groups_within_window(a: &TriageGroup, b: &TriageGroup, max_gap_ms: i64) -> bool {
    let bounds = |g: &TriageGroup| -> Option<(i64, i64)> {
        let first = g.first_seen.as_deref().and_then(parse_iso_ms);
        let last = g.last_seen.as_deref().and_then(parse_iso_ms);
        match (first, last) {
            (Some(f), Some(l)) => Some((f.min(l), f.max(l))),
            (Some(t), None) | (None, Some(t)) => Some((t, t)),
            (None, None) => None,
        }
    };
    let (Some((a_min, a_max)), Some((b_min, b_max))) = (bounds(a), bounds(b)) else {
        return true;
    };
    if a_max < b_min {
        (b_min - a_max) <= max_gap_ms
    } else if b_max < a_min {
        (a_min - b_max) <= max_gap_ms
    } else {
        true
    }
}

pub fn merge_alert_wrappers_into_group(target: &mut TriageGroup, incoming: &TriageGroup) {
    let prev_rank = verdict_rank(&target.verdict);
    let next_rank = verdict_rank(&incoming.verdict);
    if next_rank > prev_rank {
        target.verdict = incoming.verdict.clone();
        if !incoming.incident_title.is_empty() {
            target.incident_title = incoming.incident_title.clone();
        }
        if !incoming.ai_model.is_empty() {
            target.ai_model = incoming.ai_model.clone();
        }
    } else if next_rank == prev_rank
        && incoming.max_rule_level > target.max_rule_level
        && !incoming.incident_title.is_empty()
    {
        target.incident_title = incoming.incident_title.clone();
        if !incoming.ai_model.is_empty() {
            target.ai_model = incoming.ai_model.clone();
        }
    } else if target.ai_model.is_empty() && !incoming.ai_model.is_empty() {
        target.ai_model = incoming.ai_model.clone();
    }

    let mut seen_alert_ids: HashSet<String> =
        target.alerts.iter().map(|a| a.alert_id.clone()).collect();
    for item in &incoming.alerts {
        if seen_alert_ids.insert(item.alert_id.clone()) {
            target.alerts.push(item.clone());
        }
    }

    let mut agent_keys = HashSet::new();
    let mut merged_agents = Vec::new();
    for a in target.agents.iter().chain(incoming.agents.iter()) {
        if a.name.is_empty() {
            continue;
        }
        let key = format!("{}|{}", a.id, a.name);
        if agent_keys.insert(key) {
            merged_agents.push(a.clone());
        }
    }
    target.agent_name = merged_agents
        .iter()
        .map(|a| a.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    target.agents = merged_agents;

    let mut ip_keys = HashSet::new();
    let mut merged_ips = Vec::new();
    for ip in target.source_ips.iter().chain(incoming.source_ips.iter()) {
        if !ip.is_empty() && ip_keys.insert(ip.clone()) {
            merged_ips.push(ip.clone());
        }
    }
    target.source_ips = merged_ips;
    target.ip_intel = merge_ip_intel_lists(&target.ip_intel, &incoming.ip_intel);

    let mut rule_keys = HashSet::new();
    let mut merged_rules = Vec::new();
    for r in target.rule_ids.iter().chain(incoming.rule_ids.iter()) {
        if !r.is_empty() && rule_keys.insert(r.clone()) {
            merged_rules.push(r.clone());
        }
    }
    target.rule_ids = merged_rules;

    target.max_rule_level = target.max_rule_level.max(incoming.max_rule_level);
    target.severity_label = severity_label(target.max_rule_level).to_owned();
    target.alert_count = target.alerts.len();

    if target.lane.is_none() && incoming.lane.is_some() {
        target.lane = incoming.lane.clone();
    }
    if target.lane_group_key.is_none() && incoming.lane_group_key.is_some() {
        target.lane_group_key = incoming.lane_group_key.clone();
    }
    for (rid, cnt) in &incoming.rule_counts {
        *target.rule_counts.entry(rid.clone()).or_insert(0) += *cnt;
    }
    for val in &incoming.unique_values {
        if target.unique_values.len() >= 10 {
            break;
        }
        if !target.unique_values.contains(val) {
            target.unique_values.push(val.clone());
        }
    }
    for pkg in &incoming.dpkg_same_hour {
        if !target.dpkg_same_hour.contains(pkg) {
            target.dpkg_same_hour.push(pkg.clone());
        }
    }
    target.ip_also_in_lane4 |= incoming.ip_also_in_lane4;
    target.misp_match |= incoming.misp_match;
    for md in &incoming.misp_details {
        if !target.misp_details.contains(md) {
            target.misp_details.push(md.clone());
        }
    }

    let mut times: Vec<(i64, String)> = target
        .alerts
        .iter()
        .filter_map(|a| {
            extract_alert_timestamp(&a.raw_wazuh_alert).map(|ts| {
                let ms = parse_iso_ms(&ts).unwrap_or(0);
                (ms, ts)
            })
        })
        .collect();
    if !times.is_empty() {
        times.sort_by_key(|(ms, _)| *ms);
        target.first_seen = Some(times.first().unwrap().1.clone());
        target.last_seen = Some(times.last().unwrap().1.clone());
    }

    let inc_reason = incoming.ai_reasoning.trim();
    if !inc_reason.is_empty() {
        if target.ai_reasoning.trim().is_empty() {
            target.ai_reasoning = inc_reason.to_owned();
        } else if !target.ai_reasoning.contains(inc_reason) {
            let combined = format!("{} · {}", target.ai_reasoning.trim(), inc_reason);
            target.ai_reasoning = combined.chars().take(420).collect();
        }
    }
}

pub fn merge_ip_intel_lists(
    existing: &[IpIntelSummary],
    incoming: &[IpIntelSummary],
) -> Vec<IpIntelSummary> {
    let mut by_ip: HashMap<String, IpIntelSummary> = HashMap::new();
    for item in existing.iter().chain(incoming.iter()) {
        let key = item.ip.trim().to_owned();
        if key.is_empty() {
            continue;
        }
        match by_ip.get(&key) {
            Some(prev) => {
                if (item.found && !prev.found)
                    || (item.found == prev.found && item.composite_score > prev.composite_score)
                {
                    by_ip.insert(key, item.clone());
                }
            }
            None => {
                by_ip.insert(key, item.clone());
            }
        }
    }
    let mut list: Vec<IpIntelSummary> = by_ip.into_values().collect();
    list.sort_by(|a, b| {
        b.composite_score
            .cmp(&a.composite_score)
            .then_with(|| a.ip.cmp(&b.ip))
    });
    list
}

pub fn append_semantic_groups_to_list(
    target_list: &mut Vec<TriageGroup>,
    group_payloads: Vec<TriageGroup>,
) {
    const OPERATIONAL_WINDOW_MS: i64 = 30 * 60 * 1000;
    for group_payload in group_payloads {
        let incoming_family = operational_incident_family(&group_payload);
        if let Some(existing) = target_list.iter_mut().find(|g| {
            let same_key = g.tenant_mapped == group_payload.tenant_mapped
                && g.group_key == group_payload.group_key
                && g.unanalyzed == group_payload.unanalyzed;
            let same_op_family = incoming_family.as_ref().is_some_and(|fam| {
                operational_incident_family(g).as_ref() == Some(fam)
                    && groups_within_window(g, &group_payload, OPERATIONAL_WINDOW_MS)
            });
            same_key || same_op_family
        }) {
            merge_alert_wrappers_into_group(existing, &group_payload);
        } else {
            target_list.insert(0, group_payload);
        }
    }
}

pub fn summarize_counts(groups: &[TriageGroup]) -> VerdictCounts {
    let mut counts = VerdictCounts {
        true_positive: 0,
        needs_review: 0,
        false_positive: 0,
        total: groups.len(),
        total_alerts: 0,
    };
    for g in groups {
        match g.verdict.as_str() {
            "TRUE_POSITIVE" => counts.true_positive += 1,
            "FALSE_POSITIVE" => counts.false_positive += 1,
            _ => counts.needs_review += 1,
        }
        counts.total_alerts += if g.alert_count > 0 {
            g.alert_count
        } else {
            g.alerts.len()
        };
    }
    counts
}

pub fn filter_and_sort_groups(groups: &[TriageGroup], filters: &QueueFilters) -> Vec<TriageGroup> {
    let mut items = groups.to_vec();
    let verdict = filters.verdict.trim().to_ascii_uppercase();
    let tenant = filters.tenant.trim().to_ascii_lowercase();
    let q = filters.q.trim().to_ascii_lowercase();

    if !verdict.is_empty() && VALID_VERDICTS.contains(&verdict.as_str()) {
        items.retain(|g| g.verdict == verdict);
    }
    if !tenant.is_empty() {
        items.retain(|g| g.tenant_mapped.to_ascii_lowercase() == tenant);
    }
    if !q.is_empty() {
        items.retain(|g| {
            let mut parts: Vec<&str> = Vec::new();
            parts.push(&g.incident_title);
            parts.push(&g.ai_reasoning);
            parts.push(&g.tenant_mapped);
            for ip in &g.source_ips {
                parts.push(ip);
            }
            for rid in &g.rule_ids {
                parts.push(rid);
            }
            for ag in &g.agents {
                parts.push(&ag.name);
            }
            for al in &g.alerts {
                parts.push(&al.alert_id);
            }
            for intel in &g.ip_intel {
                parts.push(&intel.verdict);
                if let Some(ref isp) = intel.isp {
                    parts.push(isp);
                }
                if let Some(ref asn) = intel.asn {
                    parts.push(asn);
                }
                if let Some(ref cc) = intel.country_code {
                    parts.push(cc);
                }
                if let Some(ref sub) = intel.subnet24 {
                    parts.push(sub);
                }
            }
            parts.join(" ").to_ascii_lowercase().contains(&q)
        });
    }

    let verdict_rank = |v: &str| -> u8 {
        match v {
            "TRUE_POSITIVE" => 0,
            "NEEDS_REVIEW" => 1,
            "FALSE_POSITIVE" => 2,
            _ => 9,
        }
    };
    items.sort_by(|a, b| {
        let vo = verdict_rank(&a.verdict).cmp(&verdict_rank(&b.verdict));
        if vo != std::cmp::Ordering::Equal {
            return vo;
        }
        let a_ms = a.last_seen.as_deref().and_then(parse_iso_ms).unwrap_or(0);
        let b_ms = b.last_seen.as_deref().and_then(parse_iso_ms).unwrap_or(0);
        b_ms.cmp(&a_ms)
    });
    items
}

pub fn summarize_unanalyzed_reasons(groups: &[TriageGroup]) -> Vec<UnanalyzedReason> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for g in groups {
        if !g.unanalyzed {
            continue;
        }
        let raw = g.ai_reasoning.trim();
        let mut reason = if let Some(start) = raw.find("Unanalyzed (Ollama fallback:") {
            let rest = &raw[start + "Unanalyzed (Ollama fallback:".len()..];
            if let Some(end) = rest.find(')') {
                rest[..end].trim().to_owned()
            } else {
                rest.trim().to_owned()
            }
        } else if raw.to_ascii_lowercase().contains("analisis ai sedang off") {
            "Analisis AI sedang OFF".to_owned()
        } else if raw.is_empty() {
            "Respons AI tidak valid / tidak lengkap".to_owned()
        } else {
            raw.to_owned()
        };
        reason = reason.chars().take(140).collect();
        *counts.entry(reason).or_insert(0) += 1;
    }
    let mut list: Vec<UnanalyzedReason> = counts
        .into_iter()
        .map(|(reason, count)| UnanalyzedReason { reason, count })
        .collect();
    list.sort_by_key(|a| std::cmp::Reverse(a.count));
    list.truncate(2);
    list
}

pub fn merge_groups_in_list(
    list: &[TriageGroup],
    group_ids: &[String],
) -> Result<(Vec<TriageGroup>, TriageGroup), AppError> {
    let mut ids = Vec::new();
    for id in group_ids {
        let s = id.trim();
        if !s.is_empty() && !ids.iter().any(|x| x == s) {
            ids.push(s.to_owned());
        }
    }
    if ids.len() < 2 {
        return Err(AppError::bad_request("Pilih minimal 2 grup untuk digabungkan."));
    }

    let selected: Vec<&TriageGroup> = list.iter().filter(|g| ids.contains(&g.group_id)).collect();
    if selected.len() < 2 {
        return Err(AppError::not_found(
            "Grup yang dipilih tidak ditemukan di antrean aktif.",
        ));
    }

    let tenants: HashSet<String> = selected
        .iter()
        .map(|g| g.tenant_mapped.trim().to_ascii_lowercase())
        .collect();
    if tenants.len() > 1 {
        return Err(AppError::bad_request(
            "Tidak dapat menggabungkan grup dari tenant yang berbeda.",
        ));
    }

    let mut base = selected[0].clone();
    base.group_id = make_group_id();
    let verdict_priority = |v: &str| -> u8 {
        match v {
            "TRUE_POSITIVE" => 0,
            "NEEDS_REVIEW" => 1,
            "FALSE_POSITIVE" => 2,
            _ => 9,
        }
    };
    for other in &selected[1..] {
        if verdict_priority(&other.verdict) < verdict_priority(&base.verdict) {
            base.verdict = other.verdict.clone();
        }
        merge_alert_wrappers_into_group(&mut base, other);
    }
    if selected.len() > 1 {
        base.incident_title = format!("{} (+{} grup digabung)", base.incident_title, selected.len() - 1);
    }

    let selected_set: HashSet<String> = selected.iter().map(|g| g.group_id.clone()).collect();
    let mut next_list = vec![base.clone()];
    for g in list {
        if !selected_set.contains(&g.group_id) {
            next_list.push(g.clone());
        }
    }
    Ok((next_list, base))
}

pub struct RemoveAlertsResult {
    pub next_list: Vec<TriageGroup>,
    pub removed: Vec<AlertWrapper>,
    pub group_removed: bool,
    pub group: Option<TriageGroup>,
}

pub fn remove_alerts_from_group_in_list(
    list: &[TriageGroup],
    group_id: &str,
    alert_ids: &[String],
) -> Result<RemoveAlertsResult, AppError> {
    let gid = group_id.trim();
    if gid.is_empty() {
        return Err(AppError::bad_request("groupId wajib diisi."));
    }
    let id_set: HashSet<String> = alert_ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if id_set.is_empty() {
        return Err(AppError::bad_request("Pilih minimal 1 alert untuk dihilangkan."));
    }
    let Some(grp) = list.iter().find(|g| g.group_id == gid) else {
        return Err(AppError::not_found("Grup triage tidak ditemukan."));
    };

    let mut removed = Vec::new();
    let mut remaining = Vec::new();
    for al in &grp.alerts {
        if id_set.contains(&al.alert_id) {
            removed.push(al.clone());
        } else {
            remaining.push(al.clone());
        }
    }
    if removed.is_empty() {
        return Err(AppError::not_found(
            "Alert yang dipilih tidak ditemukan dalam grup ini.",
        ));
    }

    let mut next_list = list.to_vec();
    if remaining.is_empty() {
        next_list.retain(|g| g.group_id != gid);
        Ok(RemoveAlertsResult {
            next_list,
            removed,
            group_removed: true,
            group: None,
        })
    } else {
        let mut updated_grp = None;
        for g in &mut next_list {
            if g.group_id == gid {
                g.alerts = remaining;
                recompute_group_metadata(g);
                updated_grp = Some(g.clone());
                break;
            }
        }
        Ok(RemoveAlertsResult {
            next_list,
            removed,
            group_removed: false,
            group: updated_grp,
        })
    }
}

pub struct SplitGroupResult {
    pub next_list: Vec<TriageGroup>,
    pub source_group: TriageGroup,
    pub new_group: TriageGroup,
}

pub fn split_group_alerts_in_list(
    list: &[TriageGroup],
    group_id: &str,
    alert_ids: &[String],
    incident_title: &str,
    verdict: &str,
) -> Result<SplitGroupResult, AppError> {
    let gid = group_id.trim();
    if gid.is_empty() {
        return Err(AppError::bad_request("groupId wajib diisi."));
    }
    let id_set: HashSet<String> = alert_ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if id_set.is_empty() {
        return Err(AppError::bad_request("Pilih minimal 1 alert untuk dipisahkan."));
    }
    let Some(grp_idx) = list.iter().position(|g| g.group_id == gid) else {
        return Err(AppError::not_found("Grup triage tidak ditemukan."));
    };

    let mut next_list = list.to_vec();
    let grp = &mut next_list[grp_idx];

    let mut moved = Vec::new();
    let mut remaining = Vec::new();
    for al in &grp.alerts {
        if id_set.contains(&al.alert_id) {
            moved.push(al.clone());
        } else {
            remaining.push(al.clone());
        }
    }
    if moved.is_empty() {
        return Err(AppError::not_found(
            "Alert yang dipilih tidak ditemukan dalam grup ini.",
        ));
    }
    if remaining.is_empty() {
        return Err(AppError::bad_request(
            "Tidak dapat memisahkan semua alert dari grup; sisakan minimal 1 alert di grup asal.",
        ));
    }

    grp.alerts = remaining;
    recompute_group_metadata(grp);
    let source_group = grp.clone();

    let first_raw = &moved[0].raw_wazuh_alert;
    let first_path = extract_path_candidates(first_raw)
        .into_iter()
        .next()
        .unwrap_or_default();
    let first_desc = json_str(first_raw, &["rule", "description"])
        .unwrap_or("")
        .trim()
        .to_owned();
    let fallback_title = if !first_desc.is_empty() {
        if first_path.is_empty() {
            first_desc
        } else {
            format!("{first_desc} ({})", normalize_path(&first_path))
        }
    } else {
        let base_title = if source_group.incident_title.is_empty() {
            "Security Incident"
        } else {
            &source_group.incident_title
        };
        format!("{base_title} (Dipisah)")
    };

    let req_verdict = verdict.trim().to_ascii_uppercase();
    let chosen_verdict = if VALID_VERDICTS.contains(&req_verdict.as_str()) {
        req_verdict
    } else {
        source_group.verdict.clone()
    };
    let title = if !incident_title.trim().is_empty() {
        incident_title.trim().to_owned()
    } else {
        fallback_title
    };
    let group_key_base = if source_group.group_key.is_empty() {
        "split"
    } else {
        &source_group.group_key
    };
    let origin_label = if source_group.incident_title.is_empty() {
        &source_group.group_id
    } else {
        &source_group.incident_title
    };

    let mut new_group = TriageGroup {
        group_id: make_group_id(),
        verdict: chosen_verdict,
        unanalyzed: false,
        group_key: format!("{group_key_base}-split-{}", random_hex(2)),
        incident_title: title,
        tenant_mapped: source_group.tenant_mapped.clone(),
        max_rule_level: 0,
        severity_label: "Low".into(),
        agents: Vec::new(),
        agent_name: String::new(),
        source_ips: Vec::new(),
        rule_ids: Vec::new(),
        alert_count: moved.len(),
        ai_reasoning: format!("Dipisahkan manual oleh analis dari grup \"{origin_label}\"."),
        ai_model: source_group.ai_model.clone(),
        first_seen: None,
        last_seen: None,
        ip_intel: source_group
            .ip_intel
            .iter()
            .filter(|intel| moved.iter().any(|al| extract_src_ip(&al.raw_wazuh_alert) == intel.ip))
            .cloned()
            .collect(),
        pre_score: source_group.pre_score,
        pre_score_route: source_group.pre_score_route.clone(),
        score_signals: source_group.score_signals.clone(),
        rules_version: source_group.rules_version.clone(),
        lane: source_group.lane.clone(),
        lane_group_key: source_group.lane_group_key.clone(),
        rule_counts: BTreeMap::new(),
        unique_values: source_group.unique_values.clone(),
        dpkg_same_hour: source_group.dpkg_same_hour.clone(),
        ip_also_in_lane4: source_group.ip_also_in_lane4,
        misp_match: source_group.misp_match,
        misp_details: source_group.misp_details.clone(),
        alerts: moved,
    };
    recompute_group_metadata(&mut new_group);
    next_list.insert(grp_idx + 1, new_group.clone());

    Ok(SplitGroupResult {
        next_list,
        source_group,
        new_group,
    })
}

pub fn dismiss_groups_in_list(
    list: &[TriageGroup],
    group_ids: &[String],
    verdict: &str,
) -> (Vec<TriageGroup>, Vec<TriageGroup>) {
    let id_set: HashSet<String> = group_ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let v_filter = verdict.trim().to_ascii_uppercase();

    let mut to_remove = Vec::new();
    let mut remaining = Vec::new();
    for g in list {
        let match_id = !id_set.is_empty() && id_set.contains(&g.group_id);
        let match_verdict = !v_filter.is_empty() && g.verdict == v_filter;
        if match_id || match_verdict {
            to_remove.push(g.clone());
        } else {
            remaining.push(g.clone());
        }
    }
    (to_remove, remaining)
}

pub struct IgnoreAndExcludeOutcome {
    pub next_list: Vec<TriageGroup>,
    pub rules_added: Vec<ExclusionRule>,
    pub rules_existing: Vec<ExclusionRule>,
    pub removed_groups: usize,
    pub removed_alerts: usize,
    pub group_removed: bool,
    pub newly_excluded_entries: Vec<(String, ExcludedAlertEntry)>,
}

pub fn ignore_and_exclude_in_list<F>(
    list: &[TriageGroup],
    group_id: Option<&str>,
    alert_ids: &[String],
    group_ids: &[String],
    explicit_rules_raw: Option<&[Value]>,
    is_queue: bool,
    mut upsert_rule: F,
) -> Result<IgnoreAndExcludeOutcome, AppError>
where
    F: FnMut(ExclusionRule) -> Result<(ExclusionRule, bool), AppError>,
{
    let gid = group_id.unwrap_or("").trim();
    let clean_alert_ids: Vec<String> = alert_ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let clean_group_ids: Vec<String> = if !group_ids.is_empty() {
        group_ids
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    } else if !gid.is_empty() {
        vec![gid.to_owned()]
    } else {
        Vec::new()
    };

    let explicit_rules: Option<Vec<ExclusionRule>> = explicit_rules_raw.map(|arr| {
        arr.iter()
            .enumerate()
            .filter_map(|(i, v)| sanitize_exclusion_rule_value(v, i))
            .filter(|r| r.enabled && !r.pattern.is_empty())
            .collect()
    });
    if let Some(ref er) = explicit_rules
        && er.is_empty()
    {
        return Err(AppError::bad_request(
            "Minimal 1 rule exclude dengan pola valid harus dipilih.",
        ));
    }

    let mut rules_added: Vec<ExclusionRule> = Vec::new();
    let mut rules_existing: Vec<ExclusionRule> = Vec::new();
    let mut removed_groups = 0usize;
    let mut removed_alerts = 0usize;
    let mut newly_excluded_entries = Vec::new();

    let mut apply_rules_list = |alerts: &[AlertWrapper], candidates: Vec<ExclusionRule>| -> Result<Vec<ExclusionRule>, AppError> {
        let mut applied = Vec::new();
        for cand in candidates {
            let (rule, already_existed) = upsert_rule(cand)?;
            if already_existed {
                if !rules_existing.iter().any(|x| x.id == rule.id) {
                    rules_existing.push(rule.clone());
                }
            } else if !rules_added.iter().any(|x| x.id == rule.id) {
                rules_added.push(rule.clone());
            }
            applied.push(rule);
        }
        if let Some(first_rule) = applied.first() {
            removed_alerts += alerts.len();
            if is_queue {
                let at_iso = now_iso();
                for al in alerts {
                    newly_excluded_entries.push((
                        al.alert_id.clone(),
                        ExcludedAlertEntry {
                            rule_id: first_rule.id.clone(),
                            rule_label: first_rule.pattern.clone(),
                            at: Some(at_iso.clone()),
                        },
                    ));
                }
            }
        }
        Ok(applied)
    };

    let mut apply_for = |alerts: &[AlertWrapper], title: &str, tenant: &str| -> Result<Vec<ExclusionRule>, AppError> {
        if let Some(ref er) = explicit_rules {
            return apply_rules_list(alerts, er.clone());
        }
        let raw_vals: Vec<Value> = alerts.iter().map(|a| a.raw_wazuh_alert.clone()).collect();
        let derived = derive_exclusion_rules_from_alerts(&raw_vals, title, tenant);
        if derived.is_empty() {
            return Ok(Vec::new());
        }
        apply_rules_list(alerts, derived)
    };

    if !gid.is_empty() && !clean_alert_ids.is_empty() {
        let grp = list
            .iter()
            .find(|g| g.group_id == gid)
            .ok_or_else(|| AppError::not_found("Grup triage tidak ditemukan."))?;
        let grp_title = grp.incident_title.clone();
        let grp_tenant = grp.tenant_mapped.clone();
        let res = remove_alerts_from_group_in_list(list, gid, &clean_alert_ids)?;
        if res.group_removed {
            removed_groups = 1;
        }
        let applied = apply_for(&res.removed, &grp_title, &grp_tenant)?;
        if applied.is_empty() {
            return Err(AppError::bad_request(
                "Tidak dapat mendeteksi pola exclusion otomatis dari alert terpilih.",
            ));
        }
        Ok(IgnoreAndExcludeOutcome {
            next_list: res.next_list,
            rules_added,
            rules_existing,
            removed_groups,
            removed_alerts,
            group_removed: res.group_removed,
            newly_excluded_entries,
        })
    } else if !clean_group_ids.is_empty() {
        let (to_remove, remaining) = dismiss_groups_in_list(list, &clean_group_ids, "");
        if to_remove.is_empty() {
            return Err(AppError::not_found("Grup triage tidak ditemukan."));
        }
        removed_groups = to_remove.len();
        for grp in &to_remove {
            let _ = apply_for(&grp.alerts, &grp.incident_title, &grp.tenant_mapped)?;
        }
        Ok(IgnoreAndExcludeOutcome {
            next_list: remaining,
            rules_added,
            rules_existing,
            removed_groups,
            removed_alerts,
            group_removed: true,
            newly_excluded_entries,
        })
    } else {
        Err(AppError::bad_request(
            "Pilih grup atau alert yang akan diabaikan & di-exclude.",
        ))
    }
}

pub fn normalize_tenant_or_empty(t: &str) -> String {
    normalize_tenant_scope(t)
}
