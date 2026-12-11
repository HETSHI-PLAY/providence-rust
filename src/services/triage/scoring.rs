use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;

use crate::services::misp_client::{MispIocHit, extract_iocs_from_alert};
use crate::services::ollama_client::severity_label;
use crate::services::triage::grouping::{make_group_id, merge_ip_intel_lists, recompute_group_metadata};
use crate::services::triage::models::{
    AlertWrapper, CandidateBucket, EmbeddingDedupEntry, MAX_DEDUP_SAMPLE_ALERTS, PreScoringConfig,
    ScoreSignal, TriageBuckets, TriageGroup, format_ms_iso, now_ms,
};
use crate::services::triage::polling::normalize_group_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreScoreRoute {
    DirectSelect,
    GreyZone,
    DropLowScore,
}

impl PreScoreRoute {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirectSelect => "direct_select",
            Self::GreyZone => "grey_zone",
            Self::DropLowScore => "drop_low_score",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreScoreDecision {
    pub score: i32,
    pub route: PreScoreRoute,
    pub signals: Vec<ScoreSignal>,
}

pub fn utc_day_key_from_ms(ms: i64) -> String {
    format_ms_iso(ms).chars().take(10).collect()
}

pub fn check_frequency_spike(
    daily_counts: Option<&BTreeMap<String, BTreeMap<String, usize>>>,
    tenant: &str,
    rule_id: &str,
    cand: &CandidateBucket,
    today_key: &str,
    multiplier: f64,
) -> Option<(String, f64)> {
    let counts_map = daily_counts?;
    let current_count = cand.alerts.len();
    if current_count < 3 {
        return None;
    }
    let mult = multiplier.max(1.1);
    let t_low = tenant.trim().to_ascii_lowercase();
    let r_low = rule_id.trim().to_ascii_lowercase();

    for agent in &cand.agents {
        let a_low = agent.name.trim().to_ascii_lowercase();
        if a_low.is_empty() {
            continue;
        }
        let key = format!("{t_low}|{r_low}|{a_low}");
        if let Some(by_day) = counts_map.get(&key) {
            let mut prev_days: Vec<(&String, &usize)> = by_day
                .iter()
                .filter(|(day, _)| day.as_str() < today_key)
                .collect();
            if prev_days.is_empty() {
                continue;
            }
            prev_days.sort_by(|a, b| a.0.cmp(b.0));
            let slice_start = prev_days.len().saturating_sub(7);
            let window = &prev_days[slice_start..];
            let sum: usize = window.iter().map(|(_, c)| **c).sum();
            let avg = sum as f64 / window.len() as f64;
            if avg > 0.0 && (current_count as f64) > avg * mult {
                return Some((agent.name.clone(), avg));
            }
        }
    }
    None
}

pub fn record_daily_counts(
    daily_counts: &mut BTreeMap<String, BTreeMap<String, usize>>,
    buckets: &TriageBuckets,
    today_key: &str,
) {
    for (tenant, bmap) in buckets {
        let t_low = tenant.trim().to_ascii_lowercase();
        for cand in bmap.values() {
            let r_low = cand.rule_id.trim().to_ascii_lowercase();
            let cnt = cand.alerts.len().max(1);
            for agent in &cand.agents {
                let a_low = agent.name.trim().to_ascii_lowercase();
                if a_low.is_empty() {
                    continue;
                }
                let key = format!("{t_low}|{r_low}|{a_low}");
                let day_map = daily_counts.entry(key).or_default();
                *day_map.entry(today_key.to_owned()).or_insert(0) += cnt;
                while day_map.len() > 8 {
                    if let Some(oldest) = day_map.keys().next().cloned() {
                        day_map.remove(&oldest);
                    } else {
                        break;
                    }
                }
            }
        }
    }
    if daily_counts.len() > 10_000 {
        let excess = daily_counts.len() - 10_000;
        let keys_to_drop: Vec<String> = daily_counts.keys().take(excess).cloned().collect();
        for k in keys_to_drop {
            daily_counts.remove(&k);
        }
    }
}

fn extract_mitre_ids(mitre_val: Option<&Value>) -> Vec<String> {
    let Some(val) = mitre_val else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(id_val) = val.get("id") {
        match id_val {
            Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str().map(str::trim)
                        && !s.is_empty()
                    {
                        out.push(s.to_ascii_uppercase());
                    }
                }
            }
            Value::String(s) => {
                let t = s.trim();
                if !t.is_empty() {
                    out.push(t.to_ascii_uppercase());
                }
            }
            _ => {}
        }
    }
    out
}

fn matches_critical_agent_pattern(tenant: &str, agent_name: &str, pattern: &str) -> bool {
    let raw = pattern.trim();
    if raw.is_empty() {
        return false;
    }
    let (scoped_tenant, pat) = if let Some((t_part, p_part)) = raw.split_once(':') {
        (Some(t_part.trim().to_ascii_lowercase()), p_part.trim())
    } else {
        (None, raw)
    };
    if let Some(ref st) = scoped_tenant
        && !st.is_empty()
        && st != "*"
        && st != &tenant.trim().to_ascii_lowercase()
    {
        return false;
    }
    let pat_low = pat.to_ascii_lowercase();
    let agent_low = agent_name.trim().to_ascii_lowercase();
    if pat_low.contains('*') {
        crate::services::triage::grouping::wildcard_to_regex(&pat_low)
            .map(|re| re.is_match(&agent_low))
            .unwrap_or(false)
    } else {
        agent_low == pat_low || agent_low.contains(&pat_low)
    }
}

pub fn score_candidate(
    cand: &CandidateBucket,
    cfg: &PreScoringConfig,
    misp_hits: &HashMap<String, MispIocHit>,
    daily_counts: Option<&BTreeMap<String, BTreeMap<String, usize>>>,
    today_key: &str,
) -> PreScoreDecision {
    let mut score = 0i32;
    let mut signals = Vec::new();

    if cand.max_rule_level >= 12 {
        score += cfg.weight_high_severity;
        signals.push(ScoreSignal {
            code: "high_severity".into(),
            label: format!("Severity Lv {}", cand.max_rule_level),
            weight: cfg.weight_high_severity,
            detail: format!("rule.level {} >= 12", cand.max_rule_level),
        });
    }

    let mut matched_iocs = Vec::new();
    let mut from_misp = false;
    if !misp_hits.is_empty() {
        for al in &cand.alerts {
            for ioc in extract_iocs_from_alert(&al.raw_wazuh_alert) {
                if let Some(hit) = misp_hits.get(&ioc) {
                    matched_iocs.push(format!("MISP:{} ({})", hit.value, hit.ioc_type));
                    from_misp = true;
                    break;
                }
            }
            if !matched_iocs.is_empty() {
                break;
            }
        }
    }

    let best_intel = cand.ip_intel.iter().max_by_key(|i| {
        (
            i.has_critical_outcome,
            i.composite_score,
            i.abuse_score.unwrap_or(0),
        )
    });
    let fmt_intel = |intel: &crate::services::triage::models::IpIntelSummary| -> String {
        let abuse = intel
            .abuse_score
            .map(|a| format!(", abuse {a}"))
            .unwrap_or_default();
        format!(
            "Neuropetra:{} ({}, risk {}{})",
            intel.ip, intel.verdict, intel.composite_score, abuse
        )
    };

    if matched_iocs.is_empty()
        && let Some(intel) = best_intel
    {
        let v_low = intel.verdict.trim().to_ascii_lowercase();
        let is_high_risk = intel.has_critical_outcome
            || intel.composite_score >= cfg.ip_intel_high_threshold.clamp(1, 100)
            || matches!(v_low.as_str(), "malicious" | "critical" | "high");
        if is_high_risk {
            matched_iocs.push(fmt_intel(intel));
        }
    }

    if !matched_iocs.is_empty() {
        score += cfg.weight_ioc_match;
        signals.push(ScoreSignal {
            code: "ioc_match".into(),
            label: if from_misp {
                "IOC Match".into()
            } else {
                "IP Intel High Risk".into()
            },
            weight: cfg.weight_ioc_match,
            detail: matched_iocs.join(", "),
        });
    } else if cfg.weight_ip_suspicious != 0
        && let Some(intel) = best_intel
    {
        let v_low = intel.verdict.trim().to_ascii_lowercase();
        let is_suspicious = intel.composite_score >= cfg.ip_intel_suspicious_threshold.clamp(1, 100)
            || matches!(v_low.as_str(), "suspicious" | "medium");
        if is_suspicious {
            score += cfg.weight_ip_suspicious;
            signals.push(ScoreSignal {
                code: "ip_intel_suspicious".into(),
                label: "IP Intel Suspicious".into(),
                weight: cfg.weight_ip_suspicious,
                detail: fmt_intel(intel),
            });
        }
    }

    let mitre_ids = extract_mitre_ids(cand.mitre.as_ref());
    if !mitre_ids.is_empty() && !cfg.priority_mitre_techniques.is_empty() {
        let matched_mitre: Vec<String> = mitre_ids
            .into_iter()
            .filter(|id| {
                cfg.priority_mitre_techniques.iter().any(|pri| {
                    let p = pri.trim().to_ascii_uppercase();
                    !p.is_empty() && (id == &p || id.starts_with(&format!("{p}.")))
                })
            })
            .collect();
        if !matched_mitre.is_empty() {
            score += cfg.weight_mitre_priority;
            signals.push(ScoreSignal {
                code: "mitre_priority".into(),
                label: "MITRE Prioritas".into(),
                weight: cfg.weight_mitre_priority,
                detail: matched_mitre.join(", "),
            });
        }
    }

    if !cfg.critical_agents.is_empty() {
        let crit_hits: Vec<String> = cand
            .agents
            .iter()
            .filter(|ag| {
                cfg.critical_agents
                    .iter()
                    .any(|pat| matches_critical_agent_pattern(&cand.tenant, &ag.name, pat))
            })
            .map(|ag| ag.name.clone())
            .collect();
        if !crit_hits.is_empty() {
            score += cfg.weight_critical_agent;
            signals.push(ScoreSignal {
                code: "critical_agent".into(),
                label: "Agent Kritikal".into(),
                weight: cfg.weight_critical_agent,
                detail: crit_hits.join(", "),
            });
        }
    }

    if let Some((agent_name, avg_7d)) = check_frequency_spike(
        daily_counts,
        &cand.tenant,
        &cand.rule_id,
        cand,
        today_key,
        cfg.spike_multiplier,
    ) {
        score += cfg.weight_frequency_spike;
        signals.push(ScoreSignal {
            code: "frequency_spike".into(),
            label: "Lonjakan Frekuensi".into(),
            weight: cfg.weight_frequency_spike,
            detail: format!(
                "{agent_name}: {} vs avg 7h {:.1} (>{:.1}x)",
                cand.alerts.len(),
                avg_7d,
                cfg.spike_multiplier
            ),
        });
    }

    let rid = cand.rule_id.trim();
    if !rid.is_empty()
        && cfg
            .known_noise_rule_ids
            .iter()
            .any(|nr| nr.trim().eq_ignore_ascii_case(rid))
    {
        score += cfg.weight_known_noise;
        signals.push(ScoreSignal {
            code: "known_noise".into(),
            label: "Known Noise Rule".into(),
            weight: cfg.weight_known_noise,
            detail: format!("rule.id {rid}"),
        });
    }

    let route = if score >= cfg.direct_select_threshold {
        PreScoreRoute::DirectSelect
    } else if score >= cfg.grey_zone_min {
        PreScoreRoute::GreyZone
    } else {
        PreScoreRoute::DropLowScore
    };

    PreScoreDecision {
        score,
        route,
        signals,
    }
}

pub fn build_direct_select_group(
    cand: &CandidateBucket,
    decision: &PreScoreDecision,
    rules_version: &str,
) -> TriageGroup {
    let path_part = if cand.normalized_path.is_empty() {
        "none"
    } else {
        cand.normalized_path.as_str()
    };
    let group_key = normalize_group_key(
        &format!("rule-{}-{}-{}", cand.tenant, cand.rule_id, path_part),
        "rule-direct-select",
    );
    let incident_title = if cand.normalized_path.is_empty() {
        format!("[Rule Bypass] {}", cand.rule_desc)
    } else {
        format!("[Rule Bypass] {} ({})", cand.rule_desc, cand.normalized_path)
    };
    let sig_desc = if decision.signals.is_empty() {
        "Memenuhi ambang skor aturan deterministik.".to_owned()
    } else {
        decision
            .signals
            .iter()
            .map(|s| format!("{} ({:+}: {})", s.label, s.weight, s.detail))
            .collect::<Vec<_>>()
            .join("; ")
    };

    let mut group = TriageGroup {
        group_id: make_group_id(),
        verdict: "TRUE_POSITIVE".into(),
        unanalyzed: false,
        group_key,
        incident_title,
        tenant_mapped: cand.tenant.clone(),
        max_rule_level: cand.max_rule_level,
        severity_label: severity_label(cand.max_rule_level).to_owned(),
        agents: Vec::new(),
        agent_name: String::new(),
        source_ips: Vec::new(),
        rule_ids: Vec::new(),
        alert_count: cand.alerts.len(),
        ai_reasoning: format!(
            "Dipilih otomatis oleh Rule Engine ({rules_version}, skor {:+} — bypass LLM). Sinyal: {sig_desc}",
            decision.score
        ),
        ai_model: format!("rule-engine:{rules_version}"),
        first_seen: None,
        last_seen: None,
        ip_intel: cand.ip_intel.clone(),
        pre_score: Some(decision.score),
        pre_score_route: Some(decision.route.as_str().to_owned()),
        score_signals: decision.signals.clone(),
        rules_version: Some(rules_version.to_owned()),
        lane: None,
        lane_group_key: None,
        rule_counts: BTreeMap::new(),
        unique_values: Vec::new(),
        dpkg_same_hour: Vec::new(),
        ip_also_in_lane4: false,
        misp_match: false,
        misp_details: Vec::new(),
        alerts: cand.alerts.clone(),
    };
    recompute_group_metadata(&mut group);
    group
}

pub fn build_embedding_text(cand: &CandidateBucket) -> String {
    let raw_log: String = cand
        .samples
        .first()
        .map(|s| s.full_log.as_str())
        .or_else(|| {
            cand.alerts
                .first()
                .and_then(|a| a.raw_wazuh_alert.get("full_log"))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .chars()
        .take(500)
        .collect();
    if raw_log.is_empty() {
        cand.rule_desc.clone()
    } else {
        format!("{} | {raw_log}", cand.rule_desc)
    }
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom <= 1e-12 { 0.0 } else { dot / denom }
}

fn merge_candidate_into(target: &mut CandidateBucket, incoming: CandidateBucket) {
    target.max_rule_level = target.max_rule_level.max(incoming.max_rule_level);
    let existing_ids: HashSet<String> = target.alerts.iter().map(|a| a.alert_id.clone()).collect();
    for al in incoming.alerts {
        if !existing_ids.contains(&al.alert_id) {
            target.alerts.push(al);
        }
    }
    for ag in incoming.agents {
        let key = format!("{}|{}", ag.id, ag.name);
        if target.agent_keys.insert(key) {
            target.agents.push(ag);
        }
    }
    for ip in incoming.source_ips {
        if target.ip_keys.insert(ip.clone()) {
            target.source_ips.push(ip);
        }
    }
    for (st, cnt) in incoming.http_statuses {
        *target.http_statuses.entry(st).or_insert(0) += cnt;
    }
    for s in incoming.samples {
        if target.samples.len() >= 3 {
            break;
        }
        let skey = format!("{}|{}", s.url, s.http_status.as_deref().unwrap_or(""));
        if target.sample_keys.insert(skey) {
            target.samples.push(s);
        }
    }
    target.ip_intel = merge_ip_intel_lists(&target.ip_intel, &incoming.ip_intel);
    if let Some(inc_score) = incoming.pre_score {
        target.pre_score = Some(target.pre_score.map_or(inc_score, |cur| cur.max(inc_score)));
    }
    for sig in incoming.score_signals {
        if !target.score_signals.iter().any(|s| s.code == sig.code) {
            target.score_signals.push(sig);
        }
    }
}

pub fn dedup_candidates_by_embedding(
    cands: Vec<CandidateBucket>,
    embeddings: &[Vec<f32>],
    threshold: f64,
) -> (Vec<CandidateBucket>, usize, Vec<EmbeddingDedupEntry>) {
    if cands.len() <= 1 || embeddings.len() != cands.len() {
        return (cands, 0, Vec::new());
    }
    let thresh = threshold.clamp(0.5, 0.999);
    let mut reps: Vec<(CandidateBucket, usize)> = Vec::new();
    let mut saved = 0usize;
    let mut dedup_entries: Vec<EmbeddingDedupEntry> = Vec::new();

    for (idx, cand) in cands.into_iter().enumerate() {
        let emb = &embeddings[idx];
        let mut matched: Option<(usize, f64)> = None;
        for (rep_idx, (_, rep_emb_idx)) in reps.iter().enumerate() {
            let sim = cosine_similarity(emb, &embeddings[*rep_emb_idx]);
            if sim >= thresh {
                matched = Some((rep_idx, sim));
                break;
            }
        }
        if let Some((rep_idx, sim)) = matched {
            let entry = {
                let rep = &reps[rep_idx].0;
                let tenant = if cand.tenant.trim().is_empty() {
                    "unknown".to_owned()
                } else {
                    cand.tenant.clone()
                };
                let key = format!(
                    "{}|{}|{}",
                    tenant.to_ascii_lowercase(),
                    rep.rule_id,
                    cand.rule_id
                );
                let sample_agent = cand
                    .agents
                    .first()
                    .or_else(|| rep.agents.first())
                    .map(|a| a.name.clone())
                    .unwrap_or_default();
                let sample_ip = cand
                    .source_ips
                    .first()
                    .or_else(|| rep.source_ips.first())
                    .cloned()
                    .unwrap_or_default();
                let last_seen = cand.last_seen.clone().or_else(|| rep.last_seen.clone());

                let rep_take = rep.alerts.len().min(5);
                let cand_take = MAX_DEDUP_SAMPLE_ALERTS.saturating_sub(rep_take);
                let mut sample_alerts: Vec<AlertWrapper> = Vec::new();
                let mut seen_ids: HashSet<String> = HashSet::new();
                for al in cand.alerts.iter().rev().take(cand_take).rev() {
                    if seen_ids.insert(al.alert_id.clone()) {
                        sample_alerts.push(al.clone());
                    }
                }
                for al in rep.alerts.iter().rev().take(rep_take).rev() {
                    if sample_alerts.len() >= MAX_DEDUP_SAMPLE_ALERTS {
                        break;
                    }
                    if seen_ids.insert(al.alert_id.clone()) {
                        sample_alerts.push(al.clone());
                    }
                }
                let sample_count = sample_alerts.len();

                EmbeddingDedupEntry {
                    key,
                    tenant,
                    representative_rule_id: rep.rule_id.clone(),
                    representative_desc: rep.rule_desc.clone(),
                    merged_rule_id: cand.rule_id.clone(),
                    merged_desc: cand.rule_desc.clone(),
                    similarity: (sim * 1000.0).round() / 1000.0,
                    merged_candidates: 1,
                    merged_alerts: cand.alerts.len(),
                    sample_agent,
                    sample_ip,
                    last_seen,
                    sample_count,
                    sample_alerts,
                }
            };
            dedup_entries.push(entry);
            merge_candidate_into(&mut reps[rep_idx].0, cand);
            saved += 1;
        } else {
            reps.push((cand, idx));
        }
    }

    (
        reps.into_iter().map(|(c, _)| c).collect(),
        saved,
        dedup_entries,
    )
}

pub fn current_utc_day_key() -> String {
    utc_day_key_from_ms(now_ms())
}
