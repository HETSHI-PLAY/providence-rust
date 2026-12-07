use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Request, Response};
use laravel::routing::Params;
use serde::Deserialize;

use crate::http::handlers::{
    app_error_response, current_actor_label, json_ok, parse_json_body_as, parse_query_map,
};
use crate::services::triage::models::AiEvalQuery;
use crate::services::triage::{SaveEvaluationInput, TriageEngine};

#[derive(Deserialize)]
pub struct EvalIdParam {
    pub id: String,
}

pub async fn index(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let query = AiEvalQuery {
        model: qmap.get("model").cloned().unwrap_or_default(),
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        status: qmap.get("status").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
    };
    json_ok(engine.list_evaluations(query).await)
}

pub async fn store(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let actor = current_actor_label(&request);
    let body: SaveEvaluationInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.save_evaluation(body, actor).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn destroy(
    engine: Inject<Arc<TriageEngine>>,
    Params(params): Params<EvalIdParam>,
) -> Response {
    match engine.delete_evaluation(&params.id).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}
