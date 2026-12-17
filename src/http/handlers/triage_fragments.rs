use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{HeaderValue, Request, Response, StatusCode, header};

use crate::http::handlers::parse_query_map;
use crate::services::triage::TriageEngine;
use crate::services::triage::models::{AiEvalQuery, HistoryQuery};
use crate::views::{triage_evaluations, triage_history, triage_stats};

fn html_fragment(body: String) -> Response {
    let mut resp = Response::new((StatusCode::OK, body.into_bytes()));
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp
}

pub async fn stats_tenants(engine: Inject<Arc<TriageEngine>>) -> Response {
    let stats = engine.get_triage_stats().await;
    html_fragment(triage_stats::render_tenant_rows(&stats.per_tenant))
}

pub async fn stats_excluded(engine: Inject<Arc<TriageEngine>>) -> Response {
    let stats = engine.get_triage_stats().await;
    html_fragment(triage_stats::render_top_excluded_rows(&stats.top_excluded_rules))
}

pub async fn history_cards(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let limit = qmap
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(200);
    let query = HistoryQuery {
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
        limit,
    };
    let res = engine.list_case_history(query).await;
    html_fragment(triage_history::render_history_cards(&res.items))
}

pub async fn evaluations_models(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let query = AiEvalQuery {
        model: qmap.get("model").cloned().unwrap_or_default(),
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        status: qmap.get("status").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
    };
    let res = engine.list_evaluations(query).await;
    html_fragment(triage_evaluations::render_model_rows(&res.by_model))
}

pub async fn evaluations_confusion(
    engine: Inject<Arc<TriageEngine>>,
    request: Request,
) -> Response {
    let qmap = parse_query_map(&request);
    let query = AiEvalQuery {
        model: qmap.get("model").cloned().unwrap_or_default(),
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        status: qmap.get("status").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
    };
    let res = engine.list_evaluations(query).await;
    html_fragment(triage_evaluations::render_confusion_rows(&res.confusion))
}
