use std::fmt::Write as _;

use crate::services::triage::models::CaseHistoryEntry;
use crate::views::{esc, fmt_wib, verdict_meta};

/// Render `<article class="triage-card">` elements for Audit Case History.
pub fn render_history_cards(items: &[CaseHistoryEntry]) -> String {
    let mut out = String::new();
    for entry in items {
        let (v_label, v_cls) = verdict_meta(&entry.ai_verdict);
        let v_label_text = if entry.ai_verdict.trim().is_empty() || v_cls.is_empty() {
            if entry.ai_verdict.trim().is_empty() {
                "Manual".to_owned()
            } else {
                esc(&entry.ai_verdict)
            }
        } else {
            v_label.to_owned()
        };

        let hid = esc(&entry.history_id);
        let tenant = if entry.tenant.trim().is_empty() {
            "—".to_owned()
        } else {
            esc(&entry.tenant)
        };
        let iris_chip = entry
            .iris_case_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| format!(r#"<span class="chip mono">IRIS {}</span>"#, esc(s)))
            .unwrap_or_default();
        let count = if entry.alert_count > 0 {
            entry.alert_count
        } else {
            entry.wazuh_alert_ids.len()
        };
        let created_wib = esc(&fmt_wib(&entry.created_at));
        let created_by = entry
            .created_by
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| format!(r#"<span>· {}</span>"#, esc(s)))
            .unwrap_or_default();
        let title = if entry.incident_title.trim().is_empty() {
            "Security Incident".to_owned()
        } else {
            esc(&entry.incident_title)
        };
        let agents = join_or_dash(&entry.agents);
        let ips = join_or_dash(&entry.source_ips);
        let rules = join_or_dash(&entry.rule_ids);
        let ids_str = join_or_dash(&entry.wazuh_alert_ids);

        let _ = write!(
            out,
            r#"<article class="triage-card" data-history-id="{hid}"><div class="triage-card-head"><div class="triage-card-badges"><span class="chip mode-reporting">{tenant}</span><span class="chip {v_cls}">{v_label_text}</span>{iris_chip}<span class="chip">{count} alert</span></div><div class="triage-card-time"><span>{created_wib}</span>{created_by}</div></div><h3 class="triage-card-title">{title}</h3><div class="approval-kv-row"><span class="approval-kv-item"><strong>Agent:</strong> {agents}</span><span class="approval-kv-item"><strong>IP Sumber:</strong> <span class="mono">{ips}</span></span><span class="approval-kv-item"><strong>Rule ID:</strong> <span class="mono">{rules}</span></span></div><div class="approval-summary-box mono">{ids_str}</div><div class="triage-card-actions"><button type="button" class="btn ghost btn-xs act-hist-copy-ids" data-history-id="{hid}">Copy Alert IDs</button><button type="button" class="btn ghost btn-xs act-hist-copy-dql" data-history-id="{hid}">Copy Wazuh DQL Query</button><button type="button" class="btn primary btn-xs act-hist-fetch-wazuh" data-history-id="{hid}">Cek Detail di Wazuh</button></div></article>"#,
        );
    }
    out
}

fn join_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "—".to_owned()
    } else {
        esc(&items.join(", "))
    }
}
