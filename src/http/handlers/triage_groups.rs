use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Request, Response};
use laravel::routing::Params;
use serde::Deserialize;
use serde_json::Value;

use crate::http::handlers::{
    app_error_response, json_ok, parse_json_body_as, parse_json_value, parse_query_map,
};
use crate::services::triage::{IgnoreAndExcludeInput, TriageEngine};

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

pub async fn merge(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: MergeInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.merge_groups(true, &body.group_ids).await {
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
        .remove_alerts_from_group(true, &body.group_id, &body.alert_ids)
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
            true,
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
    match engine.dismiss_groups(true, &gids, &body.verdict).await {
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
    match engine.update_groups_verdict(true, &gids, &body.verdict).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn ignore_exclude(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: IgnoreAndExcludeInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.ignore_and_exclude(true, body).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

#[derive(Deserialize)]
pub struct GroupIdParam {
    pub id: String,
}

pub async fn show(
    engine: Inject<Arc<TriageEngine>>,
    Params(params): Params<GroupIdParam>,
    request: Request,
) -> Response {
    let qmap = parse_query_map(&request);
    let source = qmap.get("source").cloned().unwrap_or_default();
    match engine.get_group_detail(&params.id, &source).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn pre_dropped_detail(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let q = parse_query_map(&request);
    let key = q.get("key").cloned().unwrap_or_default();
    match engine.get_pre_dropped_detail(&key).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn embedding_dedup_detail(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let q = parse_query_map(&request);
    let key = q.get("key").cloned().unwrap_or_default();
    match engine.get_embedding_dedup_detail(&key).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn diverted_group_detail(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let q = parse_query_map(&request);
    let lane = q.get("lane").cloned().unwrap_or_default();
    let key = q.get("key").cloned().unwrap_or_default();
    match engine.get_diverted_group_detail(&lane, &key).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn export_diverted_groups(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let q = parse_query_map(&request);
    let lane = q.get("lane").cloned().unwrap_or_default();
    json_ok(engine.export_diverted_groups(&lane).await)
}

pub async fn reset(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let wm = body.get("watermarkTimestamp").and_then(Value::as_str);
    json_ok(engine.reset_queue(wm).await)
}

pub async fn purge(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let clear_state = body
        .get("clearState")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let include_history = body
        .get("includeHistory")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reset_watermark_to_now = body
        .get("resetWatermarkToNow")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    json_ok(
        engine
            .purge_database(clear_state, include_history, reset_watermark_to_now)
            .await,
    )
}
