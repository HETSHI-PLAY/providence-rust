use std::path::PathBuf;
use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{HeaderValue, Method, Request, Response, StatusCode, header};
use serde_json::{Map, Value, json};

use crate::config::ProvidenceConfig;
use crate::http::handlers::{hostname_from_host_header, request_proto_and_host};
use crate::services::auth_store::AuthStore;
use crate::services::triage::TriageEngine;

fn public_file_path(rel: &str) -> PathBuf {
    let local = PathBuf::from("public").join(rel);
    if local.exists() {
        return local;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("public")
        .join(rel)
}

fn text_response(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response {
    let mut resp = Response::new((status, body));
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    resp
}

async fn serve_public_file(
    rel: &str,
    content_type: &'static str,
    request: &Request,
) -> Response {
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return method_not_allowed();
    }
    let path = public_file_path(rel);
    match tokio::fs::read(&path).await {
        Ok(bytes) => text_response(StatusCode::OK, content_type, bytes),
        Err(_) => text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain; charset=utf-8",
            format!("Gagal membaca {rel}\n").into_bytes(),
        ),
    }
}

pub async fn index(request: Request) -> Response {
    let mut resp = serve_public_file("index.html", "text/html; charset=utf-8", &request).await;
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'",
        ),
    );
    resp
}

pub async fn styles_css(request: Request) -> Response {
    serve_public_file("css/styles.css", "text/css; charset=utf-8", &request).await
}

pub async fn tenants_css(request: Request) -> Response {
    serve_public_file("css/tenants.css", "text/css; charset=utf-8", &request).await
}

pub async fn app_js(request: Request) -> Response {
    serve_public_file("js/app.js", "application/javascript; charset=utf-8", &request).await
}

pub async fn triage_ui_js(request: Request) -> Response {
    serve_public_file(
        "js/triage-ui.js",
        "application/javascript; charset=utf-8",
        &request,
    )
    .await
}

pub async fn favicon(request: Request) -> Response {
    serve_public_file("favicon.svg", "image/svg+xml", &request).await
}

pub async fn healthz(request: Request) -> Response {
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return method_not_allowed();
    }
    text_response(StatusCode::OK, "text/plain; charset=utf-8", b"ok\n".to_vec())
}

pub async fn config_js(
    prov: Inject<Arc<ProvidenceConfig>>,
    auth: Inject<Arc<AuthStore>>,
    engine: Inject<Arc<TriageEngine>>,
    request: Request,
) -> Response {
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return method_not_allowed();
    }
    let cfg = engine.get_client_config().await;
    let default_ws = if cfg
        .diptera
        .default_workspace
        .trim()
        .eq_ignore_ascii_case("soc")
    {
        "soc"
    } else {
        "asoc"
    };

    let mut obj = Map::new();
    obj.insert("appName".into(), Value::String("Providence".into()));
    obj.insert("authEnabled".into(), Value::Bool(auth.auth_enabled));
    let public_url = prov.public_url.trim().trim_end_matches('/');
    if !public_url.is_empty() && !public_url.eq_ignore_ascii_case("auto") {
        if public_url.contains("{host}") {
            if let Some((_, req_host)) = request_proto_and_host(&request)
                && let Some(hostname) = hostname_from_host_header(&req_host)
            {
                obj.insert(
                    "publicUrl".into(),
                    Value::String(public_url.replace("{host}", hostname)),
                );
            }
        } else {
            obj.insert("publicUrl".into(), Value::String(public_url.to_owned()));
        }
    } else if let Some((proto, host)) = request_proto_and_host(&request) {
        obj.insert(
            "publicUrl".into(),
            Value::String(format!("{proto}://{host}")),
        );
    }
    let diptera_url = cfg.diptera.url.trim().trim_end_matches('/');
    if !diptera_url.is_empty() {
        obj.insert("dipteraUrl".into(), Value::String(diptera_url.to_owned()));
    }
    obj.insert("defaultWorkspace".into(), Value::String(default_ws.into()));
    obj.insert("knownTenants".into(), json!(cfg.known_tenants));

    let payload = Value::Object(obj);
    let js = format!(
        "window.PROVIDENCE_CONFIG = {payload};\nwindow.DIPTERA_CONFIG = window.PROVIDENCE_CONFIG;\n"
    );
    text_response(
        StatusCode::OK,
        "application/javascript; charset=utf-8",
        js.into_bytes(),
    )
}

pub fn method_not_allowed() -> Response {
    let mut resp = text_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "text/plain; charset=utf-8",
        b"Method Not Allowed\n".to_vec(),
    );
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    resp
}

pub async fn web_fallback(request: Request) -> Response {
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return method_not_allowed();
    }
    text_response(
        StatusCode::NOT_FOUND,
        "text/plain; charset=utf-8",
        "404 — hanya file aplikasi Providence yang dilayani. Buka / untuk halaman utama.\n"
            .as_bytes()
            .to_vec(),
    )
}
