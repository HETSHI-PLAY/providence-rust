use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;
use tokio::sync::{RwLock, watch};

use crate::services::exclusions::{extract_alert_timestamp, json_str};
use crate::services::ip_intel_client::IpIntelClient;
use crate::services::misp_client::{MispClient, extract_iocs_from_alert};
use crate::services::ollama_client::{MicroBatchOptions, OllamaClient, severity_label};
use crate::services::triage::grouping::{make_group_id, recompute_group_metadata};
use crate::services::triage::models::{
    AiTriageItem, AlertWrapper, CandidateBucket, EmbeddingDedupEntry, IpIntelSummary,
    MAX_PRE_DROPPED_SAMPLE_ALERTS, PollWindow, PreDroppedEntry, ServerConfig, TriageBuckets,
    TriageGroup, VALID_VERDICTS, format_ms_iso, now_iso, parse_iso_ms,
};
use crate::services::triage::scoring::{
    PreScoreRoute, build_direct_select_group, build_embedding_text, current_utc_day_key,
    dedup_candidates_by_embedding, score_candidate,
};

pub fn poll_range_ms(range: &str) -> Option<i64> {
    match range.trim().to_ascii_lowercase().as_str() {
        "15m" => Some(15 * 60_000),
        "1h" => Some(60 * 60_000),
        "6h" => Some(6 * 60 * 60_000),
        "12h" => Some(12 * 60 * 60_000),
        "24h" => Some(24 * 60 * 60_000),
        "3d" => Some(3 * 24 * 60 * 60_000),
        "7d" => Some(7 * 24 * 60 * 60_000),
        _ => None,
    }
}

pub fn severity_bounds(preset: &str, min_level: i64, max_level: i64) -> (i64, i64) {
    match preset.trim().to_ascii_lowercase().as_str() {
        "critical" => (15, 15),
        "high_critical" => (12, 15),
        "medium_critical" => (7, 15),
        "low_critical" => (0, 15),
        _ => {
            let lo = min_level.clamp(0, 15);
            let hi = max_level.clamp(lo, 15);
            (lo, hi)
        }
    }
}

pub fn normalize_group_key(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    let clean: String = trimmed
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '/' || c == ':' {
                c
            } else {
                '-'
            }
        })
        .take(120)
        .collect();
    let trimmed_dash = clean.trim_matches('-');
    if trimmed_dash.is_empty() {
        fallback.to_owned()
    } else {
        trimmed_dash.to_owned()
    }
}

pub fn build_group_from_candidate(
    cand: &CandidateBucket,
    ai: Option<&AiTriageItem>,
    ai_enabled: bool,
    err_reason: Option<&str>,
    ai_model: Option<&str>,
    rules_version: Option<&str>,
) -> TriageGroup {
    let path_part = if cand.normalized_path.is_empty() {
        "none"
    } else {
        cand.normalized_path.as_str()
    };
    let default_key = normalize_group_key(&format!("{}-{}-{}", cand.tenant, cand.rule_id, path_part), "triage-group");
    let default_title = if cand.normalized_path.is_empty() {
        cand.rule_desc.clone()
    } else {
        format!("{} ({})", cand.rule_desc, cand.normalized_path)
    };

    let (verdict, unanalyzed, group_key, incident_title, ai_reasoning) = if let Some(item) = ai
        && ai_enabled
    {
        let raw_verdict = item
            .verdict
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let chosen_verdict = if VALID_VERDICTS.contains(&raw_verdict.as_str()) {
            raw_verdict
        } else {
            "NEEDS_REVIEW".to_owned()
        };
        let key = normalize_group_key(item.group_key.as_deref().unwrap_or(""), &default_key);
        let title = item
            .incident_title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(180).collect())
            .unwrap_or_else(|| default_title.clone());
        let reasoning = item
            .ai_reasoning
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| "Dianalisis oleh AI.".to_owned());
        (chosen_verdict, false, key, title, reasoning)
    } else {
        let reason = if !ai_enabled {
            "Analisis AI sedang OFF (AI OFF) — antrean menunggu analisis AI atau review manual."
                .to_owned()
        } else if let Some(err) = err_reason {
            let short_err: String = err.trim().chars().take(180).collect();
            format!("Unanalyzed (Ollama fallback: {short_err})")
        } else {
            "Unanalyzed (Ollama fallback: Respons AI tidak valid / tidak lengkap)".to_owned()
        };
        (
            "NEEDS_REVIEW".to_owned(),
            true,
            default_key,
            default_title,
            reason,
        )
    };

    let mut group = TriageGroup {
        group_id: make_group_id(),
        verdict,
        unanalyzed,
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
        ai_reasoning,
        ai_model: if !unanalyzed {
            ai_model.unwrap_or("").trim().to_owned()
        } else {
            String::new()
        },
        first_seen: None,
        last_seen: None,
        ip_intel: cand.ip_intel.clone(),
        pre_score: cand.pre_score,
        pre_score_route: cand.pre_score_route.clone(),
        score_signals: cand.score_signals.clone(),
        rules_version: cand
            .pre_score
            .and(rules_version)
            .map(ToOwned::to_owned),
        alerts: cand.alerts.clone(),
    };
    recompute_group_metadata(&mut group);
    group
}

#[derive(Clone)]
pub struct CancelSignal {
    rx: watch::Receiver<u64>,
    expected: u64,
}

impl CancelSignal {
    pub fn new(rx: watch::Receiver<u64>, expected: u64) -> Self {
        Self { rx, expected }
    }

    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow() != self.expected
    }

    pub async fn cancelled(&mut self) {
        let _ = self.rx.wait_for(|v| *v != self.expected).await;
    }
}

async fn wait_cancel(cancel: &mut Option<CancelSignal>) {
    match cancel {
        Some(sig) => sig.cancelled().await,
        None => std::future::pending().await,
    }
}

#[derive(Debug, Clone)]
pub struct AiChunkProgress {
    pub active_tenant: String,
    pub active_model: String,
    pub processed_chunks: usize,
    pub total_chunks: usize,
    pub analyzed_count: usize,
    pub phase_message: String,
}

#[derive(Debug, Clone)]
pub struct AiBatchRunOutput {
    pub groups: Vec<TriageGroup>,
    pub analyzed_count: usize,
    pub chunk_errors: HashMap<String, String>,
    pub total_chunks: usize,
    pub cancelled: bool,
    pub pre_direct_count: usize,
    pub pre_dropped_count: usize,
    pub embedding_dedup_saved: usize,
    pub dropped_alert_ids: Vec<String>,
    pub pre_dropped_entries: Vec<PreDroppedEntry>,
    pub embedding_dedup_entries: Vec<EmbeddingDedupEntry>,
}

pub struct TenantAiRunInput<'a> {
    pub ollama: &'a OllamaClient,
    pub ip_intel_client: &'a IpIntelClient,
    pub misp_client: &'a MispClient,
    pub config_lock: &'a RwLock<ServerConfig>,
    pub force_ai: bool,
    pub by_tenant_buckets: &'a TriageBuckets,
    pub existing_groups: &'a [TriageGroup],
    pub daily_baseline: Option<&'a BTreeMap<String, BTreeMap<String, usize>>>,
    pub cancel: Option<CancelSignal>,
}

pub async fn run_ai_on_tenant_buckets<F, Fut>(
    input: TenantAiRunInput<'_>,
    mut on_progress: F,
) -> AiBatchRunOutput
where
    F: FnMut(AiChunkProgress) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let TenantAiRunInput {
        ollama,
        ip_intel_client,
        misp_client,
        config_lock,
        force_ai,
        by_tenant_buckets,
        existing_groups,
        daily_baseline,
        cancel,
    } = input;
    let mut cancel_opt = cancel;

    if cancel_opt.as_ref().is_some_and(CancelSignal::is_cancelled) {
        return AiBatchRunOutput {
            groups: Vec::new(),
            analyzed_count: 0,
            chunk_errors: HashMap::new(),
            total_chunks: 0,
            cancelled: true,
            pre_direct_count: 0,
            pre_dropped_count: 0,
            embedding_dedup_saved: 0,
            dropped_alert_ids: Vec::new(),
            pre_dropped_entries: Vec::new(),
            embedding_dedup_entries: Vec::new(),
        };
    }

    let (init_ai_enabled, init_batch_size, init_ip_intel_cfg, init_pre_cfg, init_ollama_cfg) = {
        let cfg = config_lock.read().await;
        (
            force_ai || cfg.ai_enabled,
            cfg.ollama.micro_batch_size.clamp(1, 30),
            cfg.ip_intel.clone(),
            cfg.pre_scoring.clone(),
            cfg.ollama.clone(),
        )
    };

    let all_ips: Vec<String> = by_tenant_buckets
        .values()
        .flat_map(|m| m.values())
        .flat_map(|c| c.source_ips.iter().cloned())
        .collect();
    let intel_map = tokio::select! {
        biased;
        _ = wait_cancel(&mut cancel_opt) => {
            return AiBatchRunOutput {
                groups: Vec::new(),
                analyzed_count: 0,
                chunk_errors: HashMap::new(),
                total_chunks: 0,
                cancelled: true,
                pre_direct_count: 0,
                pre_dropped_count: 0,
                embedding_dedup_saved: 0,
                dropped_alert_ids: Vec::new(),
                pre_dropped_entries: Vec::new(),
                embedding_dedup_entries: Vec::new(),
            };
        }
        res = ip_intel_client.lookup_ips(&init_ip_intel_cfg, &all_ips) => res,
    };

    let misp_hits = if init_pre_cfg.enabled && init_pre_cfg.misp_enabled {
        let all_iocs: Vec<String> = by_tenant_buckets
            .values()
            .flat_map(|m| m.values())
            .flat_map(|c| c.alerts.iter())
            .flat_map(|al| extract_iocs_from_alert(&al.raw_wazuh_alert))
            .collect();
        tokio::select! {
            biased;
            _ = wait_cancel(&mut cancel_opt) => {
                return AiBatchRunOutput {
                    groups: Vec::new(),
                    analyzed_count: 0,
                    chunk_errors: HashMap::new(),
                    total_chunks: 0,
                    cancelled: true,
                    pre_direct_count: 0,
                    pre_dropped_count: 0,
                    embedding_dedup_saved: 0,
                    dropped_alert_ids: Vec::new(),
                    pre_dropped_entries: Vec::new(),
                    embedding_dedup_entries: Vec::new(),
                };
            }
            res = misp_client.lookup_iocs(&init_pre_cfg, &all_iocs) => res,
        }
    } else {
        HashMap::new()
    };

    let today_key = current_utc_day_key();
    let mut pre_direct_count = 0usize;
    let mut pre_dropped_count = 0usize;
    let mut embedding_dedup_saved = 0usize;
    let mut dropped_alert_ids = Vec::new();
    let mut pre_dropped_entries = Vec::new();
    let mut embedding_dedup_entries = Vec::new();
    let mut out_groups = Vec::new();

    // Prepare sorted tenant list and per-tenant sorted candidate slices so chunks are deterministic.
    let mut tenant_work: Vec<(String, Vec<CandidateBucket>)> = Vec::new();

    for (tenant, bucket_map) in by_tenant_buckets {
        if bucket_map.is_empty() {
            continue;
        }
        let enriched: Vec<CandidateBucket> = bucket_map
            .values()
            .cloned()
            .map(|mut c| {
                if !intel_map.is_empty() {
                    let mut attached: Vec<IpIntelSummary> = c
                        .source_ips
                        .iter()
                        .filter_map(|ip| intel_map.get(ip).cloned())
                        .collect();
                    attached.sort_by(|a, b| {
                        b.composite_score
                            .cmp(&a.composite_score)
                            .then_with(|| a.ip.cmp(&b.ip))
                    });
                    c.ip_intel = attached;
                }
                c
            })
            .collect();

        let mut cands = if init_pre_cfg.enabled {
            let mut grey = Vec::new();
            for mut cand in enriched {
                let dec = score_candidate(&cand, &init_pre_cfg, &misp_hits, daily_baseline, &today_key);
                match dec.route {
                    PreScoreRoute::DirectSelect => {
                        pre_direct_count += cand.alerts.len();
                        out_groups.push(build_direct_select_group(
                            &cand,
                            &dec,
                            &init_pre_cfg.rules_version,
                        ));
                    }
                    PreScoreRoute::DropLowScore => {
                        pre_dropped_count += cand.alerts.len();
                        for al in &cand.alerts {
                            dropped_alert_ids.push(al.alert_id.clone());
                        }
                        let sample_agent = cand
                            .agents
                            .first()
                            .map(|a| a.name.clone())
                            .unwrap_or_default();
                        let sample_ip = cand.source_ips.first().cloned().unwrap_or_default();
                        let rid = cand.rule_id.trim().to_owned();
                        let t_low = cand.tenant.trim().to_ascii_lowercase();
                        let sample_skip = cand
                            .alerts
                            .len()
                            .saturating_sub(MAX_PRE_DROPPED_SAMPLE_ALERTS);
                        let sample_alerts = cand.alerts[sample_skip..].to_vec();
                        let sample_count = sample_alerts.len();
                        pre_dropped_entries.push(PreDroppedEntry {
                            key: format!("{t_low}|{rid}|{}", dec.score),
                            tenant: cand.tenant.clone(),
                            rule_id: rid,
                            rule_description: cand.rule_desc.clone(),
                            max_rule_level: cand.max_rule_level,
                            score: dec.score,
                            signals: dec.signals,
                            count: cand.alerts.len(),
                            sample_agent,
                            sample_ip,
                            last_seen: cand.last_seen.clone().or_else(|| Some(now_iso())),
                            sample_count,
                            sample_alerts,
                        });
                    }
                    PreScoreRoute::GreyZone => {
                        cand.pre_score = Some(dec.score);
                        cand.pre_score_route = Some(dec.route.as_str().to_owned());
                        cand.score_signals = dec.signals;
                        grey.push(cand);
                    }
                }
            }
            grey
        } else {
            enriched
        };

        if cands.is_empty() {
            continue;
        }

        cands.sort_by(|a, b| {
            a.first_seen_ms
                .unwrap_or(i64::MAX)
                .cmp(&b.first_seen_ms.unwrap_or(i64::MAX))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.candidate_id.cmp(&b.candidate_id))
        });

        if init_pre_cfg.embedding_dedup_enabled && cands.len() > 1 && init_ai_enabled {
            let texts: Vec<String> = cands.iter().map(build_embedding_text).collect();
            let emb_res = tokio::select! {
                biased;
                _ = wait_cancel(&mut cancel_opt) => {
                    return AiBatchRunOutput {
                        groups: Vec::new(),
                        analyzed_count: 0,
                        chunk_errors: HashMap::new(),
                        total_chunks: 0,
                        cancelled: true,
                        pre_direct_count: 0,
                        pre_dropped_count: 0,
                        embedding_dedup_saved: 0,
                        dropped_alert_ids: Vec::new(),
                        pre_dropped_entries: Vec::new(),
                        embedding_dedup_entries: Vec::new(),
                    };
                }
                res = ollama.embed_texts(
                    &init_ollama_cfg.base_url,
                    &init_pre_cfg.embedding_model,
                    &texts,
                    init_ollama_cfg.timeout_sec,
                ) => res,
            };
            match emb_res {
                Ok(vectors) => {
                    let (deduped, saved, entries) = dedup_candidates_by_embedding(
                        cands,
                        &vectors,
                        init_pre_cfg.embedding_similarity_threshold,
                    );
                    embedding_dedup_saved += saved;
                    embedding_dedup_entries.extend(entries);
                    cands = deduped;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Embedding dedup skipped (fail-open)");
                }
            }
        }

        // Sort candidates by incident locality (source IP or host/agent, 30m time bucket, rule group)
        // so related multi-rule alerts travel together in the same micro-batch.
        cands.sort_by_key(|c| {
            let locality = if let Some(ip) = c.source_ips.first() {
                format!("ip:{ip}")
            } else if let Some(ag) = c.agents.first() {
                format!("agent:{}", ag.name.to_ascii_lowercase())
            } else {
                "misc".to_owned()
            };
            let bucket_30m = c.first_seen_ms.unwrap_or(0) / 1_800_000;
            let primary_group = c.rule_groups.first().cloned().unwrap_or_default();
            (
                locality,
                bucket_30m,
                primary_group,
                c.rule_id.clone(),
                c.normalized_path.clone(),
                c.candidate_id.clone(),
            )
        });
        tenant_work.push((tenant.clone(), cands));
    }

    let mut existing_keys_by_tenant: HashMap<String, Vec<String>> = HashMap::new();
    for g in existing_groups {
        let entry = existing_keys_by_tenant
            .entry(g.tenant_mapped.clone())
            .or_default();
        if !g.group_key.is_empty() && !entry.contains(&g.group_key) {
            entry.push(g.group_key.clone());
        }
    }

    let mut chunk_errors = HashMap::new();
    let mut processed_chunks = 0usize;
    let mut analyzed_count = 0usize;

    if !init_ai_enabled {
        let rules_ver_opt = init_pre_cfg
            .enabled
            .then_some(init_pre_cfg.rules_version.as_str());
        for (_tenant, cands) in tenant_work {
            for cand in &cands {
                out_groups.push(build_group_from_candidate(
                    cand,
                    None,
                    false,
                    None,
                    None,
                    rules_ver_opt,
                ));
            }
        }
        return AiBatchRunOutput {
            groups: out_groups,
            analyzed_count: 0,
            chunk_errors,
            total_chunks: 0,
            cancelled: false,
            pre_direct_count,
            pre_dropped_count,
            embedding_dedup_saved,
            dropped_alert_ids,
            pre_dropped_entries,
            embedding_dedup_entries,
        };
    }

    let mut total_chunks: usize = tenant_work
        .iter()
        .map(|(_, cands)| cands.len().div_ceil(init_batch_size))
        .sum();
    let mut cancelled = false;
    let rules_ver_opt = init_pre_cfg
        .enabled
        .then_some(init_pre_cfg.rules_version.as_str());

    'tenants: for t_idx in 0..tenant_work.len() {
        if cancel_opt.as_ref().is_some_and(CancelSignal::is_cancelled) {
            cancelled = true;
            break;
        }
        let (ref tenant, ref cands) = tenant_work[t_idx];
        let mut existing_keys = existing_keys_by_tenant
            .get(tenant)
            .cloned()
            .unwrap_or_default();

        let mut cursor = 0usize;
        while cursor < cands.len() {
            if cancel_opt.as_ref().is_some_and(CancelSignal::is_cancelled) {
                cancelled = true;
                break 'tenants;
            }
            // Re-read config before every micro-batch so saved changes apply live mid-run.
            let (live_ai_enabled, live_ollama_cfg, live_max_prompt_ips) = {
                let cfg = config_lock.read().await;
                (
                    force_ai || cfg.ai_enabled,
                    cfg.ollama.clone(),
                    cfg.ip_intel.max_prompt_ips,
                )
            };
            let chunk_size = live_ollama_cfg.micro_batch_size.clamp(1, 30);
            let end = (cursor + chunk_size).min(cands.len());
            let chunk = &cands[cursor..end];
            cursor = end;

            let rem_cur = (cands.len() - end).div_ceil(chunk_size);
            let rem_other: usize = tenant_work[t_idx + 1..]
                .iter()
                .map(|(_, tc)| tc.len().div_ceil(chunk_size))
                .sum();
            total_chunks = processed_chunks + 1 + rem_cur + rem_other;

            if !live_ai_enabled {
                for cand in chunk {
                    out_groups.push(build_group_from_candidate(
                        cand,
                        None,
                        false,
                        None,
                        None,
                        rules_ver_opt,
                    ));
                }
                processed_chunks += 1;
                on_progress(AiChunkProgress {
                    active_tenant: tenant.clone(),
                    active_model: live_ollama_cfg.model.clone(),
                    processed_chunks,
                    total_chunks,
                    analyzed_count,
                    phase_message: format!(
                        "AI dinonaktifkan — melewati batch {}/{} untuk tenant {}.",
                        processed_chunks,
                        total_chunks.max(1),
                        tenant
                    ),
                })
                .await;
                continue;
            }

            on_progress(AiChunkProgress {
                active_tenant: tenant.clone(),
                active_model: live_ollama_cfg.model.clone(),
                processed_chunks,
                total_chunks,
                analyzed_count,
                phase_message: format!(
                    "Menganalisis tenant {} (batch {}/{})...",
                    tenant,
                    processed_chunks + 1,
                    total_chunks.max(1)
                ),
            })
            .await;

            let ai_map = tokio::select! {
                biased;
                _ = wait_cancel(&mut cancel_opt) => {
                    cancelled = true;
                    break 'tenants;
                }
                res = ollama.run_micro_batch(
                    &live_ollama_cfg,
                    tenant,
                    chunk,
                    &existing_keys,
                    &mut chunk_errors,
                    MicroBatchOptions {
                        depth: 0,
                        max_prompt_ips: live_max_prompt_ips,
                    },
                ) => res,
            };

            if cancel_opt.as_ref().is_some_and(CancelSignal::is_cancelled) {
                cancelled = true;
                break 'tenants;
            }

            for cand in chunk {
                let ai_item = ai_map.get(&cand.candidate_id);
                let err_reason = chunk_errors.get(&cand.candidate_id).map(String::as_str);
                let grp = build_group_from_candidate(
                    cand,
                    ai_item,
                    true,
                    err_reason,
                    Some(&live_ollama_cfg.model),
                    rules_ver_opt,
                );
                if !grp.unanalyzed {
                    analyzed_count += grp.alert_count;
                    if !existing_keys.contains(&grp.group_key) {
                        existing_keys.push(grp.group_key.clone());
                    }
                }
                out_groups.push(grp);
            }

            processed_chunks += 1;
            on_progress(AiChunkProgress {
                active_tenant: tenant.clone(),
                active_model: live_ollama_cfg.model,
                processed_chunks,
                total_chunks,
                analyzed_count,
                phase_message: format!(
                    "Selesai batch {}/{} untuk tenant {}.",
                    processed_chunks,
                    total_chunks.max(1),
                    tenant
                ),
            })
            .await;
        }
    }

    AiBatchRunOutput {
        groups: out_groups,
        analyzed_count,
        chunk_errors,
        total_chunks,
        cancelled,
        pre_direct_count,
        pre_dropped_count,
        embedding_dedup_saved,
        dropped_alert_ids,
        pre_dropped_entries,
        embedding_dedup_entries,
    }
}

pub fn resolve_poll_window(
    watermark: Option<&str>,
    now_ms_val: i64,
    poll_interval_min: u64,
) -> (PollWindow, bool) {
    let until_iso = Some(format_ms_iso(now_ms_val));
    if let Some(wm) = watermark
        && let Some(wm_ms) = parse_iso_ms(wm)
    {
        let clamped = wm_ms.min(now_ms_val);
        return (
            PollWindow {
                since_iso: Some(format_ms_iso(clamped)),
                until_iso,
            },
            false,
        );
    }
    let lookback_ms = (poll_interval_min.max(1) as i64) * 60_000;
    (
        PollWindow {
            since_iso: Some(format_ms_iso(now_ms_val - lookback_ms)),
            until_iso,
        },
        true,
    )
}

pub fn extract_newest_timestamp(hits: &[AlertWrapper]) -> Option<String> {
    let mut best: Option<(i64, String)> = None;
    for h in hits {
        if let Some(ts) = extract_alert_timestamp(&h.raw_wazuh_alert) {
            let ms = parse_iso_ms(&ts).unwrap_or(0);
            if best.as_ref().is_none_or(|(bms, _)| ms > *bms) {
                best = Some((ms, ts));
            }
        }
    }
    best.map(|(_, ts)| ts)
}

pub fn collect_seen_ids(
    processed_alert_ids: &[String],
    dismissed_alert_ids: &[String],
    case_created_alert_ids: &[String],
    groups: &[TriageGroup],
) -> HashSet<String> {
    let mut set = HashSet::with_capacity(
        processed_alert_ids.len() + dismissed_alert_ids.len() + case_created_alert_ids.len() + 64,
    );
    for id in processed_alert_ids {
        set.insert(id.clone());
    }
    for id in dismissed_alert_ids {
        set.insert(id.clone());
    }
    for id in case_created_alert_ids {
        set.insert(id.clone());
    }
    for g in groups {
        for a in &g.alerts {
            set.insert(a.alert_id.clone());
        }
    }
    set
}

pub fn alert_sort_desc(a: &Value, b: &Value) -> std::cmp::Ordering {
    let a_ms = extract_alert_timestamp(a)
        .as_deref()
        .and_then(parse_iso_ms)
        .unwrap_or(0);
    let b_ms = extract_alert_timestamp(b)
        .as_deref()
        .and_then(parse_iso_ms)
        .unwrap_or(0);
    b_ms.cmp(&a_ms)
}

pub fn build_default_rule_desc(raw: &Value) -> String {
    json_str(raw, &["rule", "description"])
        .filter(|s| !s.is_empty())
        .unwrap_or("Security Alert")
        .to_owned()
}
