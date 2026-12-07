pub mod assets;
pub mod auth;
pub mod triage_batch24h;
pub mod triage_config;
pub mod triage_evaluations;
pub mod triage_exclusions;
pub mod triage_groups;
pub mod triage_history;
pub mod triage_worker;
pub mod users;

use std::collections::HashMap;

use laravel::http::{HeaderValue, Json, Request, Response, StatusCode, header};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::http::middleware::CurrentUser;
use crate::services::auth_store::AuthUser;
use crate::services::triage::models::AppError;

fn with_no_store(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

pub fn app_error_response(err: AppError) -> Response {
    let status = StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut body = json!({
        "ok": false,
        "error": err.message,
    });
    if let Some(code) = err.code
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("code".into(), Value::String(code));
    }
    with_no_store(Response::new((status, Json(body))))
}

pub fn json_ok<T: serde::Serialize>(data: T) -> Response {
    with_no_store(Response::new((StatusCode::OK, Json(data))))
}

pub fn json_created<T: serde::Serialize>(data: T) -> Response {
    with_no_store(Response::new((StatusCode::CREATED, Json(data))))
}

pub fn parse_json_value(request: &Request) -> Result<Value, AppError> {
    let Some(bytes) = request.content() else {
        return Ok(json!({}));
    };
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    serde_json::from_slice::<Value>(bytes)
        .map_err(|e| AppError::bad_request(format!("Invalid JSON body: {e}")))
}

pub fn parse_json_body_as<T: DeserializeOwned + Default>(request: &Request) -> Result<T, AppError> {
    let Some(bytes) = request.content() else {
        return Ok(T::default());
    };
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice::<T>(bytes)
        .map_err(|e| AppError::bad_request(format!("Invalid JSON body: {e}")))
}

pub fn parse_query_map(request: &Request) -> HashMap<String, String> {
    let query = request.uri().query().unwrap_or("");
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

pub fn current_actor_label(request: &Request) -> Option<String> {
    request.extension::<CurrentUser>().map(|c| {
        if !c.0.display_name.trim().is_empty() {
            c.0.display_name.clone()
        } else {
            c.0.username.clone()
        }
    })
}

pub fn current_user_ref(request: &Request) -> Option<&AuthUser> {
    request.extension::<CurrentUser>().map(|c| &c.0)
}
