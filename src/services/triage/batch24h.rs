use std::collections::{BTreeMap, HashMap};

use crate::services::triage::models::{AppError, PollWindow, format_ms_iso, now_ms, parse_iso_ms};
use crate::services::triage::polling::poll_range_ms;

#[derive(Debug, Clone)]
pub struct ResolvedBatch24hWindow {
    pub range: String,
    pub window: PollWindow,
}

pub fn resolve_batch24h_window(
    range: Option<&str>,
    since: Option<&str>,
    until: Option<&str>,
) -> Result<ResolvedBatch24hWindow, AppError> {
    let now_val = now_ms();
    let raw_range = range.unwrap_or("24h").trim();
    let raw_since = since.unwrap_or("").trim();
    let raw_until = until.unwrap_or("").trim();

    if raw_range.eq_ignore_ascii_case("custom") || !raw_since.is_empty() {
        let since_ms = parse_iso_ms(raw_since).ok_or_else(|| {
            AppError::bad_request("Parameter waktu 'since' tidak valid (gunakan ISO timestamp).")
        })?;
        let until_ms = if raw_until.is_empty() {
            now_val
        } else {
            parse_iso_ms(raw_until).ok_or_else(|| {
                AppError::bad_request(
                    "Parameter waktu 'until' tidak valid (gunakan ISO timestamp).",
                )
            })?
        };
        if since_ms >= until_ms {
            return Err(AppError::bad_request(
                "Rentang waktu tidak valid: 'since' harus lebih kecil dari 'until'.",
            ));
        }
        let max_span_ms = 14 * 24 * 60 * 60_000;
        if until_ms - since_ms > max_span_ms {
            return Err(AppError::bad_request(
                "Rentang tarik batch maksimal 14 hari.",
            ));
        }
        return Ok(ResolvedBatch24hWindow {
            range: "custom".to_owned(),
            window: PollWindow {
                since_iso: Some(format_ms_iso(since_ms)),
                until_iso: Some(format_ms_iso(until_ms)),
            },
        });
    }

    let chosen_range = if raw_range.is_empty() {
        "24h"
    } else {
        raw_range
    };
    let span_ms = poll_range_ms(chosen_range).ok_or_else(|| {
        AppError::bad_request(format!(
            "Rentang batch tidak dikenal: {chosen_range}. Pilih 15m, 1h, 6h, 12h, 24h, 3d, 7d, atau custom."
        ))
    })?;

    Ok(ResolvedBatch24hWindow {
        range: chosen_range.to_ascii_lowercase(),
        window: PollWindow {
            since_iso: Some(format_ms_iso(now_val - span_ms)),
            until_iso: Some(format_ms_iso(now_val)),
        },
    })
}

pub fn resolve_alerts_for_exclusion(
    groups: &[crate::services::triage::models::TriageGroup],
    group_id: Option<&str>,
    group_ids: &[String],
    alert_ids: &[String],
) -> Result<(Vec<crate::services::triage::models::AlertWrapper>, String, String), AppError> {
    let gid = group_id.unwrap_or("").trim();
    let clean_alert_ids: Vec<String> = alert_ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    if !gid.is_empty() {
        let grp = groups
            .iter()
            .find(|g| g.group_id == gid)
            .ok_or_else(|| AppError::not_found("Grup triage tidak ditemukan."))?;
        let selected: Vec<_> = if clean_alert_ids.is_empty() {
            grp.alerts.clone()
        } else {
            grp.alerts
                .iter()
                .filter(|a| clean_alert_ids.contains(&a.alert_id))
                .cloned()
                .collect()
        };
        if selected.is_empty() {
            return Err(AppError::not_found(
                "Alert yang dipilih tidak ditemukan dalam grup ini.",
            ));
        }
        return Ok((
            selected,
            grp.tenant_mapped.clone(),
            grp.incident_title.clone(),
        ));
    }

    let clean_group_ids: Vec<String> = group_ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if !clean_group_ids.is_empty() {
        let selected_groups: Vec<_> = groups
            .iter()
            .filter(|g| clean_group_ids.contains(&g.group_id))
            .collect();
        if selected_groups.is_empty() {
            return Err(AppError::not_found("Grup triage tidak ditemukan."));
        }
        let mut tenant_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut alerts = Vec::new();
        for grp in &selected_groups {
            if !grp.tenant_mapped.is_empty() {
                *tenant_counts.entry(grp.tenant_mapped.clone()).or_insert(0) += grp.alerts.len().max(1);
            }
            alerts.extend(grp.alerts.clone());
        }
        let dominant_tenant = tenant_counts
            .into_iter()
            .max_by_key(|(_, c)| *c)
            .map(|(t, _)| t)
            .unwrap_or_default();
        let title = selected_groups
            .first()
            .map(|g| g.incident_title.clone())
            .unwrap_or_else(|| "Security Alert".into());
        return Ok((alerts, dominant_tenant, title));
    }

    if !clean_alert_ids.is_empty() {
        let mut alerts = Vec::new();
        let mut tenant = String::new();
        let mut title = String::new();
        for grp in groups {
            for a in &grp.alerts {
                if clean_alert_ids.contains(&a.alert_id) {
                    if tenant.is_empty() {
                        tenant = grp.tenant_mapped.clone();
                    }
                    if title.is_empty() {
                        title = grp.incident_title.clone();
                    }
                    alerts.push(a.clone());
                }
            }
        }
        if !alerts.is_empty() {
            return Ok((alerts, tenant, title));
        }
    }

    Err(AppError::bad_request(
        "Pilih grup atau alert terlebih dahulu untuk membuat saran exclusion.",
    ))
}

pub fn summarize_bucket_sample_info(
    _buckets: &HashMap<String, crate::services::triage::models::CandidateBucket>,
) -> usize {
    _buckets.values().map(|b| b.alerts.len()).sum()
}
