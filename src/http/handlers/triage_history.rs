use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Request, Response};
use laravel::routing::Params;
use serde::Deserialize;
use serde_json::json;

use crate::http::handlers::{
    app_error_response, current_actor_label, json_ok, parse_json_body_as, parse_query_map,
    wants_ssr,
};
use crate::services::triage::TriageEngine;
use crate::services::triage::history::PromoteRequest;
use crate::services::triage::models::HistoryQuery;
use crate::views::triage_history;

#[derive(Deserialize)]
pub struct HandoffTokenParam {
    pub token: String,
}

#[derive(Deserialize)]
pub struct HistoryIdParam {
    pub id: String,
}

pub async fn promote_queue(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let actor = current_actor_label(&request);
    let body: PromoteRequest = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.promote_to_case(true, body, actor).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn get_handoff(
    engine: Inject<Arc<TriageEngine>>,
    Params(params): Params<HandoffTokenParam>,
) -> Response {
    match engine.get_handoff(&params.token).await {
        Ok(handoff) => json_ok(json!({
            "ok": true,
            "handoff": handoff,
        })),
        Err(err) => app_error_response(err),
    }
}

pub async fn list_history(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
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
    let data = engine.list_case_history(query).await;
    if !wants_ssr(&request) {
        return json_ok(data);
    }
    let ssr = json!({
        "cardsHtml": triage_history::render_history_cards(&data.items),
    });
    let mut val = serde_json::to_value(&data).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("ssr".into(), ssr);
    }
    json_ok(val)
}

pub async fn fetch_history_wazuh(
    engine: Inject<Arc<TriageEngine>>,
    Params(params): Params<HistoryIdParam>,
) -> Response {
    match engine.fetch_history_wazuh_details(&params.id).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}
