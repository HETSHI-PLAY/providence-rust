use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use serde_json::Value;

use crate::services::exclusions::{extract_src_ip, json_scalar_string, json_str};
use crate::services::ip_intel_client::format_ip_intel_handoff_markdown;
use crate::services::triage::grouping::resolve_tenant;
use crate::services::triage::models::{
    AlertWrapper, AppError, CaseHistoryEntry, HANDOFF_TTL_MS, HandoffPayload, IpIntelSummary,
    MAX_ALERTS_PER_CASE, MAX_HANDOFFS, ServerConfig, StoredHandoff, TriageGroup, format_ms_iso,
    now_iso, now_ms, parse_iso_ms, random_hex,
};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromoteRequest {
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub alert_ids: Vec<String>,
    #[serde(default)]
    pub raw_alerts: Vec<Value>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub incident_title: Option<String>,
    #[serde(default)]
    pub ai_verdict: Option<String>,
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub created_by: Option<String>,
    #[serde(default)]
    pub iris_case_id: Option<String>,
    #[serde(default)]
    pub iris_ticket_number: Option<String>,
    #[serde(default)]
    pub reset_watermark: Option<bool>,
}

pub struct CollectedPromote {
    pub alerts: Vec<AlertWrapper>,
    pub tenant: String,
    pub incident_title: String,
    pub verdict: String,
    pub selected_group_ids: HashSet<String>,
}

pub fn collect_alerts_for_promote(
    req: &PromoteRequest,
    source_groups: &[TriageGroup],
    cfg: &ServerConfig,
) -> Result<CollectedPromote, AppError> {
    let mut group_ids: Vec<String> = req
        .group_ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(ref gid) = req.group_id {
        let s = gid.trim();
        if !s.is_empty() && !group_ids.iter().any(|x| x == s) {
            group_ids.push(s.to_owned());
        }
    }
    let alert_id_filter: HashSet<String> = req
        .alert_ids
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    let mut collected_alerts: Vec<AlertWrapper> = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut tenants_found: HashSet<String> = HashSet::new();
    let mut selected_group_ids: HashSet<String> = HashSet::new();
    let mut fallback_title = String::new();
    let mut fallback_verdict = String::new();

    if !group_ids.is_empty() {
        for gid in &group_ids {
            let grp = source_groups
                .iter()
                .find(|g| &g.group_id == gid)
                .ok_or_else(|| AppError::not_found("Grup triage tidak ditemukan."))?;
            selected_group_ids.insert(grp.group_id.clone());
            if !grp.tenant_mapped.is_empty() {
                tenants_found.insert(grp.tenant_mapped.to_ascii_lowercase());
            }
            if fallback_title.is_empty() && !grp.incident_title.is_empty() {
                fallback_title = grp.incident_title.clone();
            }
            if fallback_verdict.is_empty() && !grp.verdict.is_empty() {
                fallback_verdict = grp.verdict.clone();
            }
            for al in &grp.alerts {
                if !alert_id_filter.is_empty() && !alert_id_filter.contains(&al.alert_id) {
                    continue;
                }
                if seen_ids.insert(al.alert_id.clone()) {
                    collected_alerts.push(al.clone());
                }
            }
        }
    } else if !req.raw_alerts.is_empty() {
        for (idx, item) in req.raw_alerts.iter().enumerate() {
            let raw = item
                .get("raw_wazuh_alert")
                .cloned()
                .unwrap_or_else(|| item.clone());
            let aid = item
                .get("alert_id")
                .or_else(|| raw.get("_id"))
                .or_else(|| raw.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("manual_{idx}_{}", random_hex(3)));
            if seen_ids.insert(aid.clone()) {
                let t = resolve_tenant(&raw, &cfg.wazuh.tenant_mapping, &cfg.known_tenants);
                if !t.is_empty() {
                    tenants_found.insert(t.to_ascii_lowercase());
                }
                if fallback_title.is_empty()
                    && let Some(desc) = json_str(&raw, &["rule", "description"])
                    && !desc.trim().is_empty()
                {
                    fallback_title = desc.trim().to_owned();
                }
                collected_alerts.push(AlertWrapper {
                    alert_id: aid,
                    raw_wazuh_alert: raw,
                });
            }
        }
    } else if !alert_id_filter.is_empty() {
        for grp in source_groups {
            for al in &grp.alerts {
                if alert_id_filter.contains(&al.alert_id) && seen_ids.insert(al.alert_id.clone()) {
                    selected_group_ids.insert(grp.group_id.clone());
                    if !grp.tenant_mapped.is_empty() {
                        tenants_found.insert(grp.tenant_mapped.to_ascii_lowercase());
                    }
                    if fallback_title.is_empty() {
                        fallback_title = grp.incident_title.clone();
                    }
                    if fallback_verdict.is_empty() {
                        fallback_verdict = grp.verdict.clone();
                    }
                    collected_alerts.push(al.clone());
                }
            }
        }
    } else {
        return Err(AppError::bad_request(
            "groupId atau rawAlerts wajib disertakan.",
        ));
    }

    if collected_alerts.is_empty() {
        return Err(AppError::bad_request(
            "Tidak ada alert valid untuk dipromosikan.",
        ));
    }

    let explicit_tenant = req.tenant.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    if explicit_tenant.is_empty() && tenants_found.len() > 1 {
        return Err(AppError::bad_request(
            "Tidak dapat membuat 1 case dari alert lintas tenant berbeda.",
        ));
    }

    let tenant = if !explicit_tenant.is_empty() {
        explicit_tenant
    } else {
        tenants_found
            .into_iter()
            .next()
            .unwrap_or_else(|| "unassigned".into())
    };

    let incident_title = req
        .incident_title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or(if fallback_title.is_empty() {
            None
        } else {
            Some(fallback_title)
        })
        .unwrap_or_else(|| "Security Incident".into());

    let verdict = if !fallback_verdict.is_empty() {
        fallback_verdict
    } else {
        req.ai_verdict
            .as_deref()
            .or(req.verdict.as_deref())
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "MANUAL_PROMOTE".into())
    };

    Ok(CollectedPromote {
        alerts: collected_alerts,
        tenant,
        incident_title,
        verdict,
        selected_group_ids,
    })
}

pub struct HandoffBuildInput<'a> {
    pub alerts: &'a [AlertWrapper],
    pub tenant: &'a str,
    pub workspace: &'a str,
    pub incident_title: &'a str,
    pub verdict: &'a str,
    pub created_by: Option<String>,
    pub iris_case_id: Option<String>,
    pub iris_ticket_number: Option<String>,
    pub ip_intel: Vec<IpIntelSummary>,
}

pub fn build_handoff_and_history(input: HandoffBuildInput<'_>) -> (StoredHandoff, CaseHistoryEntry) {
    let HandoffBuildInput {
        alerts,
        tenant,
        workspace,
        incident_title,
        verdict,
        created_by,
        iris_case_id,
        iris_ticket_number,
        ip_intel,
    } = input;
    let created_ms = now_ms();
    let created_at = format_ms_iso(created_ms);
    let expires_at_ms = created_ms + HANDOFF_TTL_MS;
    let expires_at = format_ms_iso(expires_at_ms);
    let token = random_hex(24);
    let date_compact: String = created_at
        .chars()
        .take(10)
        .filter(|&c| c != '-')
        .collect();

    let chunks: Vec<Vec<Value>> = alerts
        .chunks(MAX_ALERTS_PER_CASE.max(1))
        .map(|c| c.iter().map(|a| a.raw_wazuh_alert.clone()).collect())
        .collect();

    let mut agent_names = Vec::new();
    let mut source_ips = Vec::new();
    let mut rule_ids = Vec::new();
    let mut alert_ids = Vec::new();

    for al in alerts {
        alert_ids.push(al.alert_id.clone());
        let raw = &al.raw_wazuh_alert;
        if let Some(ag) = json_str(raw, &["agent", "name"])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !agent_names.iter().any(|x| x == ag)
        {
            agent_names.push(ag.to_owned());
        }
        let ip = extract_src_ip(raw);
        if !ip.is_empty() && !source_ips.iter().any(|x| x == &ip) {
            source_ips.push(ip);
        }
        if let Some(rid) = json_scalar_string(raw, &["rule", "id"])
            .filter(|s| !s.is_empty())
            && !rule_ids.iter().any(|x| x == &rid)
        {
            rule_ids.push(rid);
        }
    }

    let ws_norm = if workspace.trim().eq_ignore_ascii_case("asoc") {
        "asoc".to_owned()
    } else {
        "soc".to_owned()
    };

    let ip_intel_summary = format_ip_intel_handoff_markdown(&ip_intel);

    let payload = HandoffPayload {
        token: token.clone(),
        tenant: tenant.to_owned(),
        chunks,
        incident_title: incident_title.to_owned(),
        workspace: ws_norm.clone(),
        created_by: created_by.clone(),
        created_at: created_at.clone(),
        expires_at,
        ip_intel,
        ip_intel_summary,
    };

    let history_entry = CaseHistoryEntry {
        history_id: format!("hist-{date_compact}-{}", random_hex(3)),
        created_at: now_iso(),
        created_by,
        workspace: ws_norm,
        tenant: tenant.to_owned(),
        iris_case_id: iris_case_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        iris_ticket_number: iris_ticket_number
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()),
        incident_title: incident_title.to_owned(),
        ai_verdict: verdict.to_owned(),
        agents: agent_names,
        source_ips,
        rule_ids,
        alert_count: alerts.len(),
        wazuh_alert_ids: alert_ids,
    };

    let _ = parse_iso_ms(&created_at);
    (
        StoredHandoff {
            payload,
            expires_at_ms,
        },
        history_entry,
    )
}

pub fn prune_handoffs(map: &mut HashMap<String, StoredHandoff>) {
    let now_val = now_ms();
    map.retain(|_, v| v.expires_at_ms > now_val);
    while map.len() > MAX_HANDOFFS {
        if let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, v)| v.expires_at_ms)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        } else {
            break;
        }
    }
}
