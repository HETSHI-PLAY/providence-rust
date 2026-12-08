use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use app::services::auth_store::verify_password;
use app::testing::create_with_data_dir;
use laravel::http::Method;
use laravel::testing::prelude::*;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "providence-rust-srv-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn app_open(dir: &TempDirGuard) -> Application {
    create_with_data_dir(
        &dir.path,
        &[
            ("AUTH_ENABLED", "false"),
            ("DIPTERA_URL", "http://diptera.local:8787"),
            ("DIPTERA_DEFAULT_WORKSPACE", "soc"),
            ("KNOWN_TENANTS", "wicida,petra,sgu"),
        ],
    )
}

fn app_with_auth(dir: &TempDirGuard) -> Application {
    create_with_data_dir(
        &dir.path,
        &[
            ("AUTH_ENABLED", "true"),
            ("ADMIN_USERNAME", "admin"),
            ("ADMIN_DISPLAY_NAME", "Admin Uji"),
            ("ADMIN_PASSWORD", "testpass123"),
        ],
    )
}

#[laravel::test]
async fn main_page_and_whitelisted_assets_are_served() {
    let dir = TempDirGuard::new("assets");
    let app = app_open(&dir);

    for path in [
        "/",
        "/index.html",
        "/triage",
        "/batch-24h",
        "/live",
        "/history",
        "/exclusions",
        "/prescoring",
        "/stats",
        "/evaluations",
        "/settings",
        "/css/styles.css",
        "/css/tenants.css",
        "/js/app.js",
        "/js/triage-ui.js",
        "/favicon.svg",
        "/favicon.ico",
    ] {
        let res = app.get(path).await;
        res.assert_ok()
            .assert_header("x-content-type-options", "nosniff")
            .assert_header("cache-control", "no-cache");
    }

    let index = app.get("/").await;
    index.assert_ok().assert_see("Providence");

    let triage_page = app.get("/triage").await;
    triage_page.assert_ok().assert_see("Providence");

    let health = app.get("/healthz").await;
    health.assert_ok();
    assert_eq!(health.text(), "ok\n");

    let cfg_js = app.get("/config.js").await;
    cfg_js.assert_ok();
    let cfg_text = cfg_js.text();
    assert!(cfg_text.contains("window.PROVIDENCE_CONFIG"));
    assert!(cfg_text.contains("window.DIPTERA_CONFIG"));
    assert!(cfg_text.contains("http://diptera.local:8787"));
    assert!(cfg_text.contains("\"defaultWorkspace\":\"soc\""));
    assert!(cfg_text.contains("wicida"));
}

#[laravel::test]
async fn non_whitelisted_paths_and_disallowed_methods_are_rejected() {
    let dir = TempDirGuard::new("security");
    let app = app_open(&dir);

    for bad_path in ["/.env", "/etc/passwd", "/unknown/asset.js", "/robots.txt"] {
        let res = app.get(bad_path).await;
        res.assert_not_found()
            .assert_see("404 — hanya file aplikasi Providence yang dilayani.");
    }

    app.post("/")
        .await
        .assert_status(405)
        .assert_header("allow", "GET, HEAD");
    app.post("/healthz")
        .await
        .assert_status(405)
        .assert_header("allow", "GET, HEAD");

    let head = app.request(Method::HEAD, "/healthz").await;
    head.assert_ok();

    let opts = app.request(Method::OPTIONS, "/api/triage/queue").await;
    opts.assert_ok()
        .assert_header("access-control-allow-origin", "*")
        .assert_json(json!({ "ok": true }));
}

#[laravel::test]
async fn auth_guard_uses_providence_session_cookie_and_rbac() {
    let dir = TempDirGuard::new("auth");
    let app = app_with_auth(&dir);

    app.get("/api/auth/me").await.assert_ok().assert_json(json!({
        "ok": true,
        "authEnabled": true,
        "authenticated": false,
        "user": null
    }));

    app.get("/api/triage/queue")
        .await
        .assert_unauthorized()
        .assert_json(json!({
            "ok": false,
            "code": "AUTH_REQUIRED"
        }));

    app.post("/api/auth/login")
        .json(json!({ "username": "admin", "password": "wrongpassword" }))
        .await
        .assert_unauthorized();

    let login = app
        .post("/api/auth/login")
        .json(json!({ "username": "admin", "password": "testpass123" }))
        .await;
    login
        .assert_ok()
        .assert_json(json!({
            "ok": true,
            "user": {
                "username": "admin",
                "displayName": "Admin Uji",
                "role": "admin"
            }
        }))
        .assert_header_contains("set-cookie", "providence_session=")
        .assert_header_contains("set-cookie", "HttpOnly")
        .assert_header_contains("set-cookie", "SameSite=Lax");

    app.get("/api/auth/me")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json(json!({
            "ok": true,
            "authenticated": true,
            "user": { "username": "admin", "role": "admin" }
        }));

    app.get("/api/triage/queue")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true }));

    // Admin creates an analyst user
    let create_analyst = app
        .post("/api/users")
        .with_cookies_from(&login)
        .json(json!({
            "username": "analyst1",
            "displayName": "Analis Satu",
            "password": "analystpass123",
            "role": "analyst"
        }))
        .await;
    create_analyst.assert_created().assert_json(json!({
        "ok": true,
        "user": { "username": "analyst1", "role": "analyst", "isActive": true }
    }));
    let analyst_id = create_analyst.json()["user"]["id"]
        .as_str()
        .expect("analyst id")
        .to_owned();

    // Analyst logs in: allowed on triage routes, forbidden on /api/users
    let analyst_login = app
        .post("/api/auth/login")
        .json(json!({ "username": "analyst1", "password": "analystpass123" }))
        .await;
    analyst_login.assert_ok();

    app.get("/api/triage/queue")
        .with_cookies_from(&analyst_login)
        .await
        .assert_ok();

    app.get("/api/users")
        .with_cookies_from(&analyst_login)
        .await
        .assert_forbidden();

    app.post("/api/users")
        .with_cookies_from(&analyst_login)
        .json(json!({ "username": "evil", "password": "password123" }))
        .await
        .assert_forbidden();

    // Analyst changes own password
    app.post("/api/auth/password")
        .with_cookies_from(&analyst_login)
        .json(json!({
            "currentPassword": "analystpass123",
            "newPassword": "newanalystpass123"
        }))
        .await
        .assert_ok();

    app.post("/api/auth/login")
        .json(json!({ "username": "analyst1", "password": "newanalystpass123" }))
        .await
        .assert_ok();

    // Admin cannot delete self or last active admin
    let admin_id = login.json()["user"]["id"].as_str().unwrap().to_owned();
    app.delete(format!("/api/users/{admin_id}"))
        .with_cookies_from(&login)
        .await
        .assert_bad_request();
    app.patch(format!("/api/users/{admin_id}"))
        .with_cookies_from(&login)
        .json(json!({ "isActive": false }))
        .await
        .assert_bad_request();

    // Admin updates & deletes analyst
    app.patch(format!("/api/users/{analyst_id}"))
        .with_cookies_from(&login)
        .json(json!({ "displayName": "Analis Diperbarui" }))
        .await
        .assert_ok()
        .assert_json(json!({ "user": { "displayName": "Analis Diperbarui" } }));

    app.delete(format!("/api/users/{analyst_id}"))
        .with_cookies_from(&login)
        .await
        .assert_ok();

    // Logout revokes session
    let logout = app
        .post("/api/auth/logout")
        .with_cookies_from(&login)
        .await;
    logout
        .assert_ok()
        .assert_header_contains("set-cookie", "Max-Age=0");

    app.get("/api/triage/queue")
        .with_cookies_from(&login)
        .await
        .assert_unauthorized();
}

#[laravel::test]
async fn login_rate_limit_blocks_after_ten_failed_attempts() {
    let dir = TempDirGuard::new("ratelimit");
    let app = app_with_auth(&dir);

    for _ in 0..10 {
        app.post("/api/auth/login")
            .header("x-forwarded-for", "203.0.113.99")
            .json(json!({ "username": "admin", "password": "badpassword" }))
            .await
            .assert_unauthorized();
    }

    app.post("/api/auth/login")
        .header("x-forwarded-for", "203.0.113.99")
        .json(json!({ "username": "admin", "password": "testpass123" }))
        .await
        .assert_too_many_requests();
}

#[laravel::test]
async fn public_handoff_returns_404_when_token_invalid_even_with_auth_enabled() {
    let dir = TempDirGuard::new("handoff");
    let app = app_with_auth(&dir);

    app.get("/api/triage/handoff/nonexistent-token-123")
        .await
        .assert_not_found()
        .assert_json(json!({ "ok": false }));
}

#[laravel::test]
async fn hash_credential_command_outputs_node_compatible_scrypt_hash() {
    let dir = TempDirGuard::new("cli");
    let app = app_open(&dir);

    let res = app
        .command("hash-credential hash mysecret123")
        .await;
    res.assert_successful();

    let out = res.output().trim().to_owned();
    assert!(out.starts_with("scrypt$"), "unexpected hash: {out}");
    assert!(verify_password("mysecret123", &out));
    assert!(!verify_password("wrongpass", &out));
}
