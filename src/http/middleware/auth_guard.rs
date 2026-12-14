use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Json, Next, Request, Response, StatusCode, middleware};
use serde_json::json;

use crate::http::handlers::app_error_response;
use crate::services::auth_store::{AuthStore, AuthUser};

#[derive(Debug, Clone)]
pub struct CurrentUser(pub AuthUser);

#[middleware]
pub async fn require_auth(
    auth: Inject<Arc<AuthStore>>,
    mut request: Request,
    next: Next,
) -> Response {
    if !auth.auth_enabled {
        return next.run(request).await;
    }

    match auth.authenticate_headers(request.headers()).await {
        Ok(Some(user)) => {
            request.extensions_mut().insert(CurrentUser(user));
            next.run(request).await
        }
        Ok(None) => Response::new((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "error": "Silakan login terlebih dahulu",
                "code": "AUTH_REQUIRED"
            })),
        )),
        Err(err) => app_error_response(err),
    }
}

#[middleware]
pub async fn require_admin(
    auth: Inject<Arc<AuthStore>>,
    request: Request,
    next: Next,
) -> Response {
    if !auth.auth_enabled {
        return Response::new((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Manajemen user membutuhkan autentikasi aktif"
            })),
        ));
    }

    let Some(cur) = request.extension::<CurrentUser>() else {
        return Response::new((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "error": "Silakan login terlebih dahulu",
                "code": "AUTH_REQUIRED"
            })),
        ));
    };

    if cur.0.role != "admin" {
        return Response::new((
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "Akses ditolak: hanya admin yang dapat mengelola user"
            })),
        ));
    }

    next.run(request).await
}

#[middleware]
pub async fn require_admin_if_auth_enabled(
    auth: Inject<Arc<AuthStore>>,
    request: Request,
    next: Next,
) -> Response {
    if !auth.auth_enabled {
        return next.run(request).await;
    }

    let Some(cur) = request.extension::<CurrentUser>() else {
        return Response::new((
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "ok": false,
                "error": "Silakan login terlebih dahulu",
                "code": "AUTH_REQUIRED"
            })),
        ));
    };

    if cur.0.role != "admin" {
        return Response::new((
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": "Akses ditolak: hanya admin yang dapat mengubah pengaturan atau menjalankan aksi sistem"
            })),
        ));
    }

    next.run(request).await
}
