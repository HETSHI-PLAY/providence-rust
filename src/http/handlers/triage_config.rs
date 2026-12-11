use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Request, Response};
use serde_json::json;

use crate::http::handlers::{
    app_error_response, hostname_from_host_header, json_ok, parse_json_value,
    request_proto_and_host,
};
use crate::services::triage::TriageEngine;

pub async fn get_config(engine: Inject<Arc<TriageEngine>>) -> Response {
    let config = engine.get_client_config().await;
    json_ok(json!({ "ok": true, "config": config }))
}

pub async fn update_config(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.update_config(body).await {
        Ok(config) => json_ok(json!({ "ok": true, "config": config })),
        Err(err) => app_error_response(err),
    }
}

pub async fn test_wazuh(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.test_wazuh(Some(body)).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn test_ollama(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.test_ollama(Some(body)).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn test_diptera(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let url = body.get("url").and_then(|v| v.as_str());
    let ws = body.get("defaultWorkspace").and_then(|v| v.as_str());
    let req_host = request_proto_and_host(&request)
        .and_then(|(_, h)| hostname_from_host_header(&h).map(ToOwned::to_owned));
    match engine.test_diptera(url, ws, req_host.as_deref()).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn resolve_tenants(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = parse_json_value(&request).ok();
    match engine.resolve_tenants(body).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn test_ip_intel(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    match engine.test_ip_intel(Some(body)).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn enrich_ip_intel(engine: Inject<Arc<TriageEngine>>) -> Response {
    match engine.enrich_existing_groups_ip_intel().await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}

pub async fn test_misp(engine: Inject<Arc<TriageEngine>>, request: Request) -> Response {
    let body = parse_json_value(&request).ok();
    match engine.test_misp(body).await {
        Ok(res) => json_ok(res),
        Err(err) => app_error_response(err),
    }
}
