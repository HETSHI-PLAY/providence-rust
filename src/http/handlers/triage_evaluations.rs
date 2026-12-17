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
use crate::services::triage::models::{AiEvalQuery, AiEvaluationsResponse};
use crate::services::triage::{SaveEvaluationInput, TriageEngine};
use crate::views::triage_evaluations;

#[derive(Deserialize)]
pub struct EvalIdParam {
    pub id: String,
}

fn eval_ssr_json(res: &AiEvaluationsResponse) -> serde_json::Value {
    let ssr = json!({
        "modelRowsHtml": triage_evaluations::render_model_rows(&res.by_model),
        "confusionRowsHtml": triage_evaluations::render_confusion_rows(&res.confusion),
        "pendingHtml": triage_evaluations::render_pending_rows(&res.pending_groups),
        "historyRowsHtml": triage_evaluations::render_history_rows(&res.items),
    });
    let mut val = serde_json::to_value(res).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("ssr".into(), ssr);
    }
    val
}

pub async fn index(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let qmap = parse_query_map(&request);
    let query = AiEvalQuery {
        model: qmap.get("model").cloned().unwrap_or_default(),
        tenant: qmap.get("tenant").cloned().unwrap_or_default(),
        status: qmap.get("status").cloned().unwrap_or_default(),
        q: qmap.get("q").cloned().unwrap_or_default(),
    };
    let res = engine.list_evaluations(query).await;
    if wants_ssr(&request) {
        json_ok(eval_ssr_json(&res))
    } else {
        json_ok(res)
    }
}

pub async fn store(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let use_ssr = wants_ssr(&request);
    let actor = current_actor_label(&request);
    let body: SaveEvaluationInput = match parse_json_body_as(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.save_evaluation(body, actor).await {
        Ok(mut res) => {
            if use_ssr && let Some(obj) = res.as_object_mut() {
                let eval = engine.list_evaluations(AiEvalQuery::default()).await;
                obj.insert("evaluations".into(), eval_ssr_json(&eval));
            }
            json_ok(res)
        }
        Err(err) => app_error_response(err),
    }
}

pub async fn destroy(
    engine: Inject<Arc<TriageEngine>>,
    Params(params): Params<EvalIdParam>,
    request: Request,
) -> Response {
    let use_ssr = wants_ssr(&request);
    match engine.delete_evaluation(&params.id).await {
        Ok(mut res) => {
            if use_ssr && let Some(obj) = res.as_object_mut() {
                let eval = engine.list_evaluations(AiEvalQuery::default()).await;
                obj.insert("evaluations".into(), eval_ssr_json(&eval));
            }
            json_ok(res)
        }
        Err(err) => app_error_response(err),
    }
}
