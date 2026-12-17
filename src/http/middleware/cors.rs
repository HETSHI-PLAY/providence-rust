use laravel::http::{HeaderValue, Json, Method, Next, Request, Response, StatusCode, header, middleware};
use serde_json::json;

use crate::http::handlers::request_proto_and_host;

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

fn origin_matches_request_host(origin: &str, request: &Request) -> bool {
    let Some((proto, req_host)) = request_proto_and_host(request) else {
        return false;
    };
    let Ok(origin_url) = url::Url::parse(origin) else {
        return false;
    };
    let Ok(req_url) = url::Url::parse(&format!("{proto}://{req_host}")) else {
        return false;
    };
    let (Some(oh), Some(rh)) = (origin_url.host_str(), req_url.host_str()) else {
        return false;
    };
    origin_url.scheme().eq_ignore_ascii_case(req_url.scheme())
        && oh.eq_ignore_ascii_case(rh)
        && origin_url.port_or_known_default() == req_url.port_or_known_default()
}

#[middleware]
pub async fn api_cors(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    if !path.starts_with("/api/") && path != "/api" {
        return next.run(request).await;
    }

    let is_handoff = path.starts_with("/api/triage/handoff/");
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let same_origin = origin
        .as_deref()
        .is_some_and(|orig| origin_matches_request_host(orig, &request));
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
    if let Some(ref orig) = origin
        && same_origin
        && let Ok(orig_val) = HeaderValue::from_str(orig)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, orig_val);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    } else if let Some(ref orig) = origin
        && is_handoff
        && is_private_or_local_origin(orig)
        && let Ok(orig_val) = HeaderValue::from_str(orig)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, orig_val);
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
    if wants_pna && (same_origin || is_handoff) {
        headers.insert(
            header::HeaderName::from_static("access-control-allow-private-network"),
            HeaderValue::from_static("true"),
        );
    }
    response
}
