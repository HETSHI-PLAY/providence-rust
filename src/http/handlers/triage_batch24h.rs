use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Json, Request, Response, StatusCode};
use serde::Deserialize;

use crate::http::handlers::{
    app_error_response, current_actor_label, json_ok, parse_json_body_as, parse_query_map,
};
use crate::services::triage::history::PromoteRequest;
use crate::services::triage::models::QueueFilters;
use crate::services::triage::{Batch24hRunInput, IgnoreAndExcludeInput, TriageEngine};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MergeInput {
    #[serde(default)]
    group_ids: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveAlertsInput {
    #[serde(default)]
    group_id: String,
    #[serde(default)]
    alert_ids: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SplitInput {
    #[serde(default)]
    group_id: String,
    #[serde(default)]
    alert_ids: Vec<String>,
    #[serde(default)]
    incident_title: String,
    #[serde(default)]
    verdict: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DismissInput {
    #[serde(default)]
    group_ids: Vec<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    verdict: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetVerdictInput {
    #[serde(default)]
    group_ids: Vec<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    verdict: String,
}

pub async fn snapshot(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let compact = matches!(qmap.get("compact").map(String::as_str), Some("1" | "true"));
    let filters = QueueFilters {
        verdict: qmap.get("verdict").cloned().unwrap_or_default(),
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
    };
    if compact {
        json_ok(engine.get_batch24h_snapshot_compact(filters).await)
    } else {
        json_ok(engine.get_batch24h_snapshot(filters).await)
    }
}

pub async fn run(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: Batch24hRunInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.start_batch24h_pull(body).await {
        Ok(payload) => Response::new((StatusCode::ACCEPTED, Json(payload))),
        Err(err) => app_error_response(err),
    }
}

pub async fn cancel(engine: Inject<Arc<TriageEngine>>) -> Response {
    json_ok(engine.cancel_batch24h_pull().await)
}

pub async fn clear(engine: Inject<Arc<TriageEngine>>) -> Response {
    json_ok(engine.clear_batch24h().await)
}

pub async fn merge(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: MergeInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.merge_groups(false, &body.group_ids).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn remove_alerts(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: RemoveAlertsInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine
        .remove_alerts_from_group(false, &body.group_id, &body.alert_ids)
        .await
    {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn split(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: SplitInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine
        .split_group_alerts(
            false,
            &body.group_id,
            &body.alert_ids,
            &body.incident_title,
            &body.verdict,
        )
        .await
    {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn dismiss(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: DismissInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let mut gids = body.group_ids;
    if gids.is_empty()
        && let Some(gid) = body.group_id
        && !gid.trim().is_empty()
    {
        gids.push(gid);
    }
    match engine.dismiss_groups(false, &gids, &body.verdict).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn set_verdict(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: SetVerdictInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let mut gids = body.group_ids;
    if gids.is_empty()
        && let Some(gid) = body.group_id
        && !gid.trim().is_empty()
    {
        gids.push(gid);
    }
    match engine.update_groups_verdict(false, &gids, &body.verdict).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn ignore_exclude(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: IgnoreAndExcludeInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.ignore_and_exclude(false, body).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn promote(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let actor = current_actor_label(&request);
    let body: PromoteRequest = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.promote_to_case(false, body, actor).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}
