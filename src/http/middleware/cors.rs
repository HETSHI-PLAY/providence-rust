use laravel::http::{HeaderValue, Json, Method, Next, Request, Response, StatusCode, header, middleware};
use serde_json::json;

#[middleware]
pub async fn api_cors(request: Request, next: Next) -> Response {
    if !request.uri().path().starts_with("/api/") && request.uri().path() != "/api" {
        return next.run(request).await;
    }

    let is_options = request.method() == Method::OPTIONS;
    let mut response = if is_options {
        Response::new((StatusCode::OK, Json(json!({ "ok": true }))))
    } else {
        next.run(request).await
    };

    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PATCH, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    response
}
