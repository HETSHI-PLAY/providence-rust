pub mod triage_evaluations;
pub mod triage_history;
pub mod triage_stats;

use crate::services::triage::models::parse_iso_ms;

/// HTML-escape untrusted string data before embedding inside SSR markup.
pub fn esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Format an ISO timestamp in WIB (`UTC+07:00`) as `DD/MM/YYYY, HH:MM:SS`.
pub fn fmt_wib(iso: &str) -> String {
    let trimmed = iso.trim();
    if trimmed.is_empty() {
        return "—".to_owned();
    }
    let Some(ms) = parse_iso_ms(trimmed) else {
        return trimmed.to_owned();
    };
    let shifted_ms = ms.saturating_add(7 * 3_600_000);
    let Ok(ts) = jiff::Timestamp::from_millisecond(shifted_ms) else {
        return trimmed.to_owned();
    };
    let s = ts.to_string();
    let Some(core) = s.get(0..19) else {
        return trimmed.to_owned();
    };
    // `core` is YYYY-MM-DDTHH:MM:SS
    let (yyyy, mm, dd, time) = (
        &core[0..4],
        &core[5..7],
        &core[8..10],
        &core[11..19],
    );
    format!("{dd}/{mm}/{yyyy}, {time}")
}

/// Return `(label, css_class)` for a triage verdict.
pub fn verdict_meta(verdict: &str) -> (&'static str, &'static str) {
    match verdict.trim() {
        "TRUE_POSITIVE" => ("True Positive", "verdict-tp"),
        "NEEDS_REVIEW" => ("Perlu Ditinjau", "verdict-review"),
        "FALSE_POSITIVE" => ("False Positive", "verdict-fp"),
        _ => ("Manual", ""),
    }
}
