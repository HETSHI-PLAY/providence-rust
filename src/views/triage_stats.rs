use std::fmt::Write as _;

use crate::services::triage::models::{ExcludedRuleHit, TenantStatRow};
use crate::views::{esc, fmt_wib};

/// Render `<tr>` rows for the tenant summary table in Ringkasan & KPI.
pub fn render_tenant_rows(rows: &[TenantStatRow]) -> String {
    let mut out = String::new();
    for r in rows {
        let tenant = esc(&r.tenant);
        let _ = write!(
            out,
            r#"<tr><td><span class="chip mode-reporting">{tenant}</span></td><td class="mono">{ag} grup ({aa} alert)</td><td class="mono">{cc}</td><td class="mono">{ca}</td><td class="mono">{er}</td></tr>"#,
            ag = r.active_groups,
            aa = r.active_alerts,
            cc = r.cases_created,
            ca = r.case_alerts,
            er = r.exclusion_rules,
        );
    }
    out
}

/// Render `<tr>` rows for the top-triggered exclusion rules table.
pub fn render_top_excluded_rows(rows: &[ExcludedRuleHit]) -> String {
    let mut out = String::new();
    for r in rows {
        let label = esc(&r.rule_label);
        let tenant_badge = if r.tenant.trim().is_empty() {
            r#"<span class="chip">Global</span>"#.to_owned()
        } else {
            format!(
                r#"<span class="chip mode-reporting">{}</span>"#,
                esc(&r.tenant)
            )
        };
        let last = r
            .last_at
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| esc(&fmt_wib(s)))
            .unwrap_or_else(|| "—".to_owned());
        let _ = write!(
            out,
            r#"<tr><td class="mono">{label}</td><td>{tenant_badge}</td><td class="mono">{cnt}</td><td class="mono">{last}</td></tr>"#,
            cnt = r.count,
        );
    }
    out
}
