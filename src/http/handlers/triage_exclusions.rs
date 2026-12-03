use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Request, Response};
use laravel::routing::Params;
use serde::Deserialize;

use crate::http::handlers::{
    app_error_response, json_created, json_ok, parse_json_body_as, parse_json_value,
    parse_query_map,
};
use crate::services::triage::{SuggestExclusionInput, TriageEngine};

#[derive(Deserialize)]
pub struct ExclusionIdParam {
    pub id: String,
}

pub async fn list(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let tenant = qmap.get("tenant").map(String::as_str);
    let q = qmap.get("q").map(String::as_str);
    json_ok(engine.list_exclusion_rules(tenant, q).await)
}

pub async fn create(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.add_exclusion_rule(body).await {
        Ok((already_existed, payload)) => {
            if already_existed {
                json_ok(payload)
            } else {
                json_created(payload)
            }
        }
        Err(err) => app_error_response(err),
    }
}

pub async fn update(
    engine: Inject<Arc<TriageEngine>>,
    Params(params): Params<ExclusionIdParam>,
    request: Request,
) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.update_exclusion_rule(&params.id, body).await {
        Ok(payload) => json_ok(payload),
        Err(err) => app_error_response(err),
    }
}

pub async fn destroy(
    engine: Inject<Arc<TriageEngine>>,
    Params(params): Params<ExclusionIdParam>,
) -> Response {
    match engine.delete_exclusion_rule(&params.id).await {
        Ok(payload) => json_ok(payload),
        Err(err) => app_error_response(err),
    }
}

pub async fn suggest(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: SuggestExclusionInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let is_queue = body.source.as_deref() != Some("batch24h");
    match engine.suggest_exclusions(is_queue, body).await {
        Ok(payload) => json_ok(payload),
        Err(err) => app_error_response(err),
    }
}

pub async fn ai_suggest(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body: SuggestExclusionInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let is_queue = body.source.as_deref() != Some("batch24h");
    match engine.ai_suggest_exclusions(is_queue, body).await {
        Ok(payload) => json_ok(payload),
        Err(err) => app_error_response(err),
    }
}
