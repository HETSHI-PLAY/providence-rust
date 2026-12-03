use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Request, Response};
use laravel::routing::Params;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::handlers::{
    app_error_response, current_user_ref, json_created, json_ok, parse_json_value,
};
use crate::services::auth_store::{AuthStore, UpdateUserInput, extract_session_token};

#[derive(Deserialize)]
pub struct UserIdParam {
    pub id: String,
}

pub async fn list(auth: Inject<Arc<AuthStore>>) -> Response {
    match auth.list_users().await {
        Ok(users) => json_ok(json!({
            "ok": true,
            "users": users,
        })),
        Err(err) => app_error_response(err),
    }
}

pub async fn create(auth: Inject<Arc<AuthStore>>, request: Request) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let username = body.get("username").and_then(Value::as_str).unwrap_or("");
    let display_name = body.get("displayName").and_then(Value::as_str);
    let password = body.get("password").and_then(Value::as_str).unwrap_or("");
    let role = body.get("role").and_then(Value::as_str);

    match auth
        .create_user(username, display_name, password, role)
        .await
    {
        Ok(user) => json_created(json!({
            "ok": true,
            "user": user,
        })),
        Err(err) => app_error_response(err),
    }
}

pub async fn update(
    auth: Inject<Arc<AuthStore>>,
    Params(params): Params<UserIdParam>,
    request: Request,
) -> Response {
    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let input = UpdateUserInput {
        display_name: body
            .get("displayName")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        role: body.get("role").and_then(Value::as_str).map(ToOwned::to_owned),
        is_active: body.get("isActive").and_then(Value::as_bool),
        password: body
            .get("password")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    };
    let actor = current_user_ref(&request).cloned();
    let token = extract_session_token(request.headers());

    match auth
        .update_user(&params.id, input, actor.as_ref(), token.as_deref())
        .await
    {
        Ok(user) => json_ok(json!({
            "ok": true,
            "user": user,
        })),
        Err(err) => app_error_response(err),
    }
}

pub async fn destroy(
    auth: Inject<Arc<AuthStore>>,
    Params(params): Params<UserIdParam>,
    request: Request,
) -> Response {
    let actor = current_user_ref(&request).cloned();
    match auth.delete_user(&params.id, actor.as_ref()).await {
        Ok(()) => json_ok(json!({ "ok": true })),
        Err(err) => app_error_response(err),
    }
}
