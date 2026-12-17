use std::fmt::Write as _;

use crate::services::triage::models::{
    AiEvalConfusion, AiEvalModelRow, AiEvalPendingGroup, AiEvaluationEntry,
};
use crate::views::{esc, fmt_wib, verdict_meta};

/// Render `<tr>` rows for the Ollama model performance table.
pub fn render_model_rows(rows: &[AiEvalModelRow]) -> String {
    let mut out = String::new();
    for r in rows {
        let model = esc(&r.model);
        let acc_cls = if r.accuracy_pct >= 80.0 {
            "is-ok"
        } else {
            "is-fix"
        };
        let recall_cls = if r.escalation_recall_pct >= 95.0 {
            "is-ok"
        } else {
            "is-fix"
        };
        let _ = write!(
            out,
            r#"<tr><td class="mono">{model}</td><td class="mono">{total}</td><td class="mono">{correct}</td><td class="mono">{incorrect}</td><td><span class="eval-status-badge {acc_cls}">{acc}%</span></td><td><span class="eval-status-badge {recall_cls}" title="Strict TP Recall: {tp_rec}%">{esc_rec}%</span></td><td><span class="eval-score-badge">{avg:.2}</span></td></tr>"#,
            total = r.total,
            correct = r.correct,
            incorrect = r.incorrect,
            acc = r.accuracy_pct,
            tp_rec = r.tp_recall_pct,
            esc_rec = r.escalation_recall_pct,
            avg = r.avg_score,
        );
    }
    out
}

/// Render `<tr>` rows for the 3x3 AI vs Analyst confusion matrix.
pub fn render_confusion_rows(cf: &AiEvalConfusion) -> String {
    let matrix = [
        ("AI: True Positive", cf.tp_as_tp, cf.tp_as_review, cf.tp_as_fp, 1usize),
        ("AI: Perlu Ditinjau", cf.review_as_tp, cf.review_as_review, cf.review_as_fp, 2usize),
        ("AI: False Positive", cf.fp_as_tp, cf.fp_as_review, cf.fp_as_fp, 3usize),
    ];
    let cell_cls = |col: usize, match_col: usize, val: usize| -> &'static str {
        if col == match_col {
            "eval-cell-match"
        } else if val > 0 {
            "eval-cell-miss"
        } else {
            ""
        }
    };
    let mut out = String::new();
    for (label, c1, c2, c3, match_col) in matrix {
        let _ = write!(
            out,
            r#"<tr><td><strong>{label}</strong></td><td class="mono {cls1}">{c1}</td><td class="mono {cls2}">{c2}</td><td class="mono {cls3}">{c3}</td></tr>"#,
            cls1 = cell_cls(1, match_col, c1),
            cls2 = cell_cls(2, match_col, c2),
            cls3 = cell_cls(3, match_col, c3),
        );
    }
    out
}

/// Render up to 30 pending evaluation rows with `data-group-id` & `data-source` attributes.
pub fn render_pending_rows(pending: &[AiEvalPendingGroup]) -> String {
    let mut out = String::new();
    for g in pending.iter().take(30) {
        let (ai_label, ai_cls) = verdict_meta(&g.ai_verdict);
        let gid = esc(&g.group_id);
        let src = esc(&g.source);
        let tenant = if g.tenant.trim().is_empty() {
            "unassigned".to_owned()
        } else {
            esc(&g.tenant)
        };
        let model = if g.ai_model.trim().is_empty() {
            "—".to_owned()
        } else {
            esc(&g.ai_model)
        };
        let status_chip = if g.evaluated {
            format!(
                r#"<span class="eval-status-badge is-ok">Dinilai · Skor {}/5</span>"#,
                g.existing_score.unwrap_or(5)
            )
        } else {
            r#"<span class="chip">Belum Dinilai</span>"#.to_owned()
        };
        let title = if g.incident_title.trim().is_empty() {
            "Security Incident".to_owned()
        } else {
            esc(&g.incident_title)
        };
        let reasoning = if g.ai_reasoning.trim().is_empty() {
            "—".to_owned()
        } else {
            esc(&g.ai_reasoning)
        };
        let action_label = if g.evaluated {
            "Edit Nilai"
        } else {
            "Koreksi / Nilai"
        };

        let _ = write!(
            out,
            r#"<div class="eval-pending-row" data-group-id="{gid}" data-source="{src}"><div class="eval-pending-main"><div class="triage-card-badges"><span class="chip {ai_cls}">AI: {ai_label}</span><span class="chip mode-reporting">{tenant}</span><span class="chip ai-indigo mono">{model}</span><span class="chip">{cnt} alert</span>{status_chip}</div><strong>{title}</strong><span class="field-hint">{reasoning}</span></div><div class="eval-pending-actions"><button type="button" class="btn ghost btn-xs act-eval-agree" data-group-id="{gid}" data-source="{src}">Sesuai ✓</button><button type="button" class="btn ai btn-xs act-eval-open" data-group-id="{gid}" data-source="{src}">{action_label}</button></div></div>"#,
            cnt = g.alert_count,
        );
    }
    out
}

/// Render `<tr>` rows for the AI evaluation & correction history table.
pub fn render_history_rows(items: &[AiEvaluationEntry]) -> String {
    let mut out = String::new();
    for ev in items {
        let (ai_label, ai_cls) = verdict_meta(&ev.ai_verdict);
        let (an_label, an_cls) = verdict_meta(&ev.analyst_verdict);
        let ts_raw = if !ev.updated_at.trim().is_empty() {
            &ev.updated_at
        } else {
            &ev.created_at
        };
        let ts = esc(&fmt_wib(ts_raw));
        let tenant = if ev.tenant.trim().is_empty() {
            "—".to_owned()
        } else {
            esc(&ev.tenant)
        };
        let title = if ev.incident_title.trim().is_empty() {
            "—".to_owned()
        } else {
            esc(&ev.incident_title)
        };
        let rules = if ev.rule_ids.is_empty() {
            "—".to_owned()
        } else {
            esc(&ev.rule_ids.join(", "))
        };
        let model = if ev.ai_model.trim().is_empty() {
            "—".to_owned()
        } else {
            esc(&ev.ai_model)
        };
        let (status_cls, status_text) = if ev.is_correct {
            ("is-ok", "Tepat")
        } else {
            ("is-fix", "Dikoreksi")
        };
        let note = if ev.note.trim().is_empty() {
            "—".to_owned()
        } else {
            esc(&ev.note)
        };
        let by = if ev.evaluated_by.trim().is_empty() {
            "analis".to_owned()
        } else {
            esc(&ev.evaluated_by)
        };
        let id = esc(&ev.id);

        let _ = write!(
            out,
            r#"<tr data-eval-id="{id}"><td class="mono">{ts}</td><td><div><span class="chip mode-reporting">{tenant}</span> <strong>{title}</strong></div><div class="field-hint mono">Rule: {rules} · {cnt} alert</div></td><td class="mono">{model}</td><td><span class="chip {ai_cls}">{ai_label}</span><span> → </span><span class="chip {an_cls}">{an_label}</span></td><td><span class="eval-score-badge">{score}/5</span><span class="eval-status-badge {status_cls}">{status_text}</span></td><td><div>{note}</div><div class="field-hint">Oleh: {by}</div></td><td><button type="button" class="btn danger btn-xs act-eval-del" data-eval-id="{id}">Hapus</button></td></tr>"#,
            cnt = ev.alert_count,
            score = ev.score,
        );
    }
    out
}
