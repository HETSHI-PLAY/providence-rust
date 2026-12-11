use laravel::http::{HeaderValue, Json, Method, Next, Request, Response, StatusCode, header, middleware};
use serde_json::json;

pub fn is_private_or_local_origin(origin: &str) -> bool {
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    match parsed.host() {
        Some(url::Host::Domain(domain)) => {
            let d = domain.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost"
                || d.ends_with(".local")
                || d.ends_with(".lan")
                || d.ends_with(".home.arpa")
                || d.ends_with(".internal")
        }
        Some(url::Host::Ipv4(ip)) => {
            let octets = ip.octets();
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        }
        Some(url::Host::Ipv6(ip)) => {
            let segs = ip.segments();
            ip.is_loopback() || (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80
        }
        None => false,
    }
}

#[middleware]
pub async fn api_cors(request: Request, next: Next) -> Response {
    if !request.uri().path().starts_with("/api/") && request.uri().path() != "/api" {
        return next.run(request).await;
    }

    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let wants_pna = request
        .headers()
        .get("access-control-request-private-network")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    let is_options = request.method() == Method::OPTIONS;
    let mut response = if is_options {
        Response::new((StatusCode::OK, Json(json!({ "ok": true }))))
    } else {
        next.run(request).await
    };

    let has_origin = origin.is_some();
    let headers = response.headers_mut();
    if let Some(orig) = origin
        && is_private_or_local_origin(&orig)
        && let Ok(orig_val) = HeaderValue::from_str(&orig)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, orig_val);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    } else {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        if has_origin {
            headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        }
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    if wants_pna {
        headers.insert(
            header::HeaderName::from_static("access-control-allow-private-network"),
            HeaderValue::from_static("true"),
        );
    }
    response
}
