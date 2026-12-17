use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{HeaderValue, Json, Request, Response, StatusCode, header};
use serde_json::{Value, json};

use crate::http::handlers::{app_error_response, is_request_https, json_ok, parse_json_value};
use crate::http::middleware::CurrentUser;
use crate::services::auth_store::{
    AuthStore, build_clear_session_cookie, build_session_cookie, extract_session_token,
};

pub async fn me(auth: Inject<Arc<AuthStore>>, request: Request) -> Response {
    if !auth.auth_enabled {
        return json_ok(json!({
            "ok": true,
            "authEnabled": false,
            "authenticated": true,
            "user": null,
        }));
    }

    match auth.authenticate_headers(request.headers()).await {
        Ok(Some(user)) => json_ok(json!({
            "ok": true,
            "authEnabled": true,
            "authenticated": true,
            "user": user,
        })),
        Ok(None) => json_ok(json!({
            "ok": true,
            "authEnabled": true,
            "authenticated": false,
            "user": null,
        })),
        Err(err) => app_error_response(err),
    }
}

pub async fn login(auth: Inject<Arc<AuthStore>>, request: Request) -> Response {
    if !auth.auth_enabled {
        return Response::new((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "Autentikasi belum diaktifkan pada server ini",
            })),
        ));
    }

    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let username = body.get("username").and_then(Value::as_str).unwrap_or("");
    let password = body.get("password").and_then(Value::as_str).unwrap_or("");
    let ua = request.header("user-agent").unwrap_or("");
    let forwarded = request
        .header("x-forwarded-for")
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let client_ip = forwarded.unwrap_or_else(|| request.ip().to_string());

    let cookie_secure = auth.effective_cookie_secure(is_request_https(&request));
    match auth.login(username, password, ua, &client_ip).await {
        Ok(res) => {
            let cookie_val = build_session_cookie(&res.token, res.max_age_sec, cookie_secure);
            let mut resp = Response::new((
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "user": res.user,
                })),
            ));
            if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
                resp.headers_mut().append(header::SET_COOKIE, hv);
            }
            resp
        }
        Err(err) => app_error_response(err),
    }
}

pub async fn logout(auth: Inject<Arc<AuthStore>>, request: Request) -> Response {
    if let Some(token) = extract_session_token(request.headers()) {
        let _ = auth.logout(&token).await;
    }
    let clear_val = build_clear_session_cookie(auth.effective_cookie_secure(is_request_https(&request)));
    let mut resp = Response::new((StatusCode::OK, Json(json!({ "ok": true }))));
    if let Ok(hv) = HeaderValue::from_str(&clear_val) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn change_password(auth: Inject<Arc<AuthStore>>, request: Request) -> Response {
    if !auth.auth_enabled {
        return Response::new((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Autentikasi tidak aktif" })),
        ));
    }
    let Some(cur) = request.extension::<CurrentUser>().cloned() else {
        return Response::new((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Autentikasi tidak aktif" })),
        ));
    };

    let body = match parse_json_value(&request) {
        Ok(v) => v,
        Err(e) => return app_error_response(e),
    };
    let current_password = body
        .get("currentPassword")
        .and_then(Value::as_str)
        .unwrap_or("");
    let new_password = body
        .get("newPassword")
        .and_then(Value::as_str)
        .unwrap_or("");
    let token = extract_session_token(request.headers());

    match auth
        .change_own_password(
            &cur.0.id,
            current_password,
            new_password,
            token.as_deref(),
        )
        .await
    {
        Ok(()) => json_ok(json!({
            "ok": true,
            "message": "Password berhasil diubah."
        })),
        Err(err) => app_error_response(err),
    }
}
