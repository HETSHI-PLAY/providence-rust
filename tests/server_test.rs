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
        "/monitor",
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
            .assert_header("referrer-policy", "no-referrer")
            .assert_header("permissions-policy", "camera=(), microphone=(), geolocation=()")
            .assert_header("cache-control", "no-cache");
    }

    assert_eq!(app.config().section::<laravel::config::server::Server>().port, 9999);

    let index = app.get("/").await;
    index
        .assert_ok()
        .assert_see("Providence")
        .assert_header_contains("content-security-policy", "object-src 'none'");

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

#[laravel::test]
async fn private_lan_cors_and_pna_headers_work_for_dhcp_ips() {
    let dir = TempDirGuard::new("lan-cors");
    let app = app_open(&dir);

    for origin in [
        "http://192.168.1.55:8787",
        "http://10.20.30.40:8787",
        "http://172.16.5.10:8787",
        "http://100.64.1.2:8787",
        "http://providence.local:8787",
    ] {
        // Cross-origin private LAN handoff (public endpoint) reflects origin & PNA without credentials
        let handoff_opts = app
            .request(Method::OPTIONS, "/api/triage/handoff/tok123")
            .header("origin", origin)
            .header("access-control-request-private-network", "true")
            .await;
        handoff_opts
            .assert_ok()
            .assert_header("access-control-allow-origin", origin)
            .assert_header_missing("access-control-allow-credentials")
            .assert_header("vary", "Origin")
            .assert_header("access-control-allow-private-network", "true")
            .assert_json(json!({ "ok": true }));

        // Cross-origin private LAN request to authenticated API must NOT expose credentials
        let api_opts = app
            .request(Method::OPTIONS, "/api/triage/queue")
            .header("host", "192.168.1.55:9999")
            .header("origin", origin)
            .header("access-control-request-private-network", "true")
            .await;
        api_opts
            .assert_ok()
            .assert_header("access-control-allow-origin", "*")
            .assert_header_missing("access-control-allow-credentials")
            .assert_header("vary", "Origin")
            .assert_json(json!({ "ok": true }));
    }

    // Same-origin request keeps credentials allowed
    let same_origin_opts = app
        .request(Method::OPTIONS, "/api/triage/queue")
        .header("host", "192.168.1.55:9999")
        .header("origin", "http://192.168.1.55:9999")
        .header("access-control-request-private-network", "true")
        .await;
    same_origin_opts
        .assert_ok()
        .assert_header("access-control-allow-origin", "http://192.168.1.55:9999")
        .assert_header("access-control-allow-credentials", "true")
        .assert_header("vary", "Origin")
        .assert_header("access-control-allow-private-network", "true");

    let external = app
        .request(Method::OPTIONS, "/api/triage/queue")
        .header("origin", "https://example.com")
        .await;
    external
        .assert_ok()
        .assert_header("access-control-allow-origin", "*")
        .assert_header_missing("access-control-allow-credentials")
        .assert_header("vary", "Origin");
}

#[laravel::test]
async fn analyst_cannot_modify_system_config_probe_endpoints_or_purge() {
    let dir = TempDirGuard::new("rbac-config");
    let app = app_with_auth(&dir);

    let admin_login = app
        .post("/api/auth/login")
        .json(json!({ "username": "admin", "password": "testpass123" }))
        .await;
    admin_login.assert_ok();

    app.post("/api/users")
        .with_cookies_from(&admin_login)
        .json(json!({
            "username": "analyst_sec",
            "displayName": "Analis Keamanan",
            "password": "analystpass123",
            "role": "analyst"
        }))
        .await
        .assert_created();

    let analyst_login = app
        .post("/api/auth/login")
        .json(json!({ "username": "analyst_sec", "password": "analystpass123" }))
        .await;
    analyst_login.assert_ok();

    // Analyst can still read config and triage queue
    app.get("/api/triage/config")
        .with_cookies_from(&analyst_login)
        .await
        .assert_ok();
    app.get("/api/triage/queue")
        .with_cookies_from(&analyst_login)
        .await
        .assert_ok();

    // Analyst is forbidden from mutating system config, probing arbitrary URLs, or purging/resetting queue
    app.post("/api/triage/config")
        .with_cookies_from(&analyst_login)
        .json(json!({ "aiEnabled": false }))
        .await
        .assert_forbidden();
    app.post("/api/triage/test-wazuh")
        .with_cookies_from(&analyst_login)
        .json(json!({ "url": "http://127.0.0.1:9200" }))
        .await
        .assert_forbidden();
    app.post("/api/triage/purge")
        .with_cookies_from(&analyst_login)
        .json(json!({}))
        .await
        .assert_forbidden();
    app.post("/api/triage/reset")
        .with_cookies_from(&analyst_login)
        .json(json!({}))
        .await
        .assert_forbidden();

    // Admin succeeds
    app.post("/api/triage/config")
        .with_cookies_from(&admin_login)
        .json(json!({ "aiEnabled": false }))
        .await
        .assert_ok();
}

#[laravel::test]
async fn login_per_ip_spray_rate_limit_blocks_across_usernames() {
    let dir = TempDirGuard::new("spray-limit");
    let app = app_with_auth(&dir);

    for i in 0..30 {
        app.post("/api/auth/login")
            .header("x-forwarded-for", "198.51.100.77")
            .json(json!({
                "username": format!("spray_user_{i}"),
                "password": "wrongpassword"
            }))
            .await
            .assert_unauthorized();
    }

    app.post("/api/auth/login")
        .header("x-forwarded-for", "198.51.100.77")
        .json(json!({ "username": "admin", "password": "testpass123" }))
        .await
        .assert_too_many_requests();
}

#[laravel::test]
async fn config_js_auto_derives_public_url_from_request_host_for_dhcp() {
    let dir = TempDirGuard::new("dhcp-public-url");
    let app = create_with_data_dir(
        &dir.path,
        &[
            ("AUTH_ENABLED", "false"),
            ("PROVIDENCE_PUBLIC_URL", ""),
            ("DIPTERA_URL", "http://{host}:8787"),
        ],
    );

    let lan_a = app
        .get("/config.js")
        .header("host", "192.168.1.55:9999")
        .await;
    lan_a.assert_ok();
    assert!(lan_a.text().contains("\"publicUrl\":\"http://192.168.1.55:9999\""));

    let lan_b = app
        .get("/config.js")
        .header("host", "10.10.2.88:9999")
        .await;
    lan_b.assert_ok();
    assert!(lan_b.text().contains("\"publicUrl\":\"http://10.10.2.88:9999\""));

    let proxied = app
        .get("/config.js")
        .header("host", "127.0.0.1:9999")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "soc.internal")
        .await;
    proxied.assert_ok();
    assert!(proxied.text().contains("\"publicUrl\":\"https://soc.internal\""));

    assert_eq!(
        app::services::triage::resolve_dynamic_diptera_url("http://{host}:8787", Some("10.10.2.88")),
        "http://10.10.2.88:8787"
    );
    assert_eq!(
        app::services::triage::resolve_dynamic_diptera_url(":8787", Some("192.168.1.55")),
        "http://192.168.1.55:8787"
    );
}

#[laravel::test]
async fn cookie_secure_auto_adapts_between_http_lan_and_https_proxy() {
    let dir = TempDirGuard::new("cookie-auto");
    let app = create_with_data_dir(
        &dir.path,
        &[
            ("AUTH_ENABLED", "true"),
            ("COOKIE_SECURE", "auto"),
            ("ADMIN_USERNAME", "admin"),
            ("ADMIN_PASSWORD", "testpass123"),
        ],
    );

    let http_login = app
        .post("/api/auth/login")
        .header("host", "192.168.1.55:9999")
        .json(json!({ "username": "admin", "password": "testpass123" }))
        .await;
    http_login
        .assert_ok()
        .assert_header_contains("set-cookie", "providence_session=");
    let http_cookie = http_login.header("set-cookie").unwrap_or("");
    assert!(
        !http_cookie.contains("; Secure"),
        "HTTP LAN cookie must not include Secure flag: {http_cookie}"
    );

    let https_login = app
        .post("/api/auth/login")
        .header("host", "192.168.1.55:9999")
        .header("x-forwarded-proto", "https")
        .json(json!({ "username": "admin", "password": "testpass123" }))
        .await;
    https_login
        .assert_ok()
        .assert_header_contains("set-cookie", "providence_session=")
        .assert_header_contains("set-cookie", "; Secure");
}

#[laravel::test]
async fn providence_setup_command_initializes_env_and_preserves_existing_secrets() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    let dir = TempDirGuard::new("cli-setup");
    let app = app_open(&dir);
    let env_path = dir.path.join(".env");
    let env_str = env_path.to_string_lossy().into_owned();

    let first = app
        .command_args([
            "setup",
            "--env-file",
            &env_str,
            "--example",
            ".env.example",
            "--non-interactive",
            "--port",
            "9999",
            "--admin-user",
            "hetshi",
            "--postgres-image",
            "malisper/pgrust:v0.4-beta",
        ])
        .await;
    first.assert_successful();

    let body1 = std::fs::read_to_string(&env_path).expect("read generated .env");
    let extract = |body: &str, key: &str| -> String {
        body.lines()
            .filter_map(|line| {
                let (k, v) = line.split_once('=')?;
                (k.trim() == key).then(|| v.trim().to_owned())
            })
            .next_back()
            .unwrap_or_default()
    };

    let app_key1 = extract(&body1, "APP_KEY");
    let pg_pw1 = extract(&body1, "PGPASSWORD");
    assert!(app_key1.starts_with("base64:"), "APP_KEY must start with base64:: {app_key1}");
    let decoded = BASE64
        .decode(app_key1.trim_start_matches("base64:"))
        .expect("decode base64 APP_KEY");
    assert_eq!(decoded.len(), 32);
    assert!(!pg_pw1.is_empty(), "PGPASSWORD should be generated");
    assert_eq!(extract(&body1, "PORT"), "9999");
    assert_eq!(extract(&body1, "HOST"), "0.0.0.0");
    assert_eq!(extract(&body1, "ADMIN_USERNAME"), "hetshi");
    assert_eq!(extract(&body1, "POSTGRES_IMAGE"), "malisper/pgrust:v0.4-beta");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&env_path)
            .expect("stat .env")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let second = app
        .command_args([
            "setup",
            "--env-file",
            &env_str,
            "--non-interactive",
        ])
        .await;
    second.assert_successful();

    let body2 = std::fs::read_to_string(&env_path).expect("read second .env");
    assert_eq!(extract(&body2, "APP_KEY"), app_key1);
    assert_eq!(extract(&body2, "PGPASSWORD"), pg_pw1);

    let skip_env = dir.path.join(".env.skip");
    let skip_str = skip_env.to_string_lossy().into_owned();
    app.command_args([
        "setup",
        "--env-file",
        &skip_str,
        "--example",
        ".env.example",
        "--non-interactive",
        "--skip-pg-password",
    ])
    .await
    .assert_successful();
    let skip_body = std::fs::read_to_string(&skip_env).expect("read skip env");
    assert_eq!(extract(&skip_body, "PGPASSWORD"), "");
}

#[laravel::test]
async fn providence_doctor_command_outputs_json_and_flags_invalid_admin_hash() {
    let dir = TempDirGuard::new("cli-doctor");
    let app = app_open(&dir);
    let good_env = dir.path.join(".env.good");
    let good_str = good_env.to_string_lossy().into_owned();

    app.command_args([
        "setup",
        "--env-file",
        &good_str,
        "--example",
        ".env.example",
        "--non-interactive",
        "--port",
        "9999",
    ])
    .await
    .assert_successful();

    let ok_res = app
        .command_args(["doctor", "--env-file", &good_str, "--json"])
        .await;
    ok_res.assert_successful();
    let ok_json: serde_json::Value =
        serde_json::from_str(ok_res.output().trim()).expect("valid doctor json");
    assert_eq!(ok_json["ok"], json!(true));
    assert_eq!(ok_json["errors"], json!(0));

    let bad_env = dir.path.join(".env.bad");
    let bad_str = bad_env.to_string_lossy().into_owned();
    std::fs::write(
        &bad_env,
        "AUTH_ENABLED=true\nADMIN_USERNAME=admin\nADMIN_PASSWORD_HASH=not-a-valid-hash\nDATA_DIR=./data\n",
    )
    .expect("write bad env");

    let bad_res = app
        .command_args(["doctor", "--env-file", &bad_str, "--json"])
        .await;
    bad_res.assert_exit_code(1);
    let bad_json: serde_json::Value =
        serde_json::from_str(bad_res.output().trim()).expect("valid bad doctor json");
    assert_eq!(bad_json["ok"], json!(false));
    assert_eq!(bad_json["errors"], json!(1));
}

#[laravel::test]
async fn rust_ssr_views_escape_html_and_serve_fragment_endpoints() {
    use app::services::triage::models::{CaseHistoryEntry, TenantStatRow};
    use app::views::{triage_history, triage_stats};

    let xss_rows = vec![TenantStatRow {
        tenant: "<script>alert(1)</script>".to_owned(),
        active_groups: 2,
        active_alerts: 5,
        tp_alerts: 3,
        review_alerts: 2,
        fp_alerts: 0,
        cases_created: 1,
        case_alerts: 3,
        exclusion_rules: 4,
    }];
    let rows_html = triage_stats::render_tenant_rows(&xss_rows);
    assert!(rows_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!rows_html.contains("<script>"));

    let xss_hist = vec![CaseHistoryEntry {
        history_id: "h\"onerror=x".to_owned(),
        created_at: "2026-12-16T08:00:00Z".to_owned(),
        created_by: Some("<img src=x>".to_owned()),
        workspace: "asoc".to_owned(),
        tenant: "acme".to_owned(),
        iris_case_id: Some("CASE-1".to_owned()),
        iris_ticket_number: None,
        incident_title: "<svg onload=alert(1)>".to_owned(),
        ai_verdict: "TRUE_POSITIVE".to_owned(),
        agents: vec!["srv-01".to_owned()],
        source_ips: vec!["1.2.3.4".to_owned()],
        rule_ids: vec!["31103".to_owned()],
        alert_count: 1,
        wazuh_alert_ids: vec!["alt-1".to_owned()],
    }];
    let hist_html = triage_history::render_history_cards(&xss_hist);
    assert!(hist_html.contains("&lt;svg onload=alert(1)&gt;"));
    assert!(hist_html.contains("data-history-id=\"h&quot;onerror=x\""));
    assert!(!hist_html.contains("<svg"));

    let dir = TempDirGuard::new("ssr-routes");
    let app = app_open(&dir);

    let stats_ssr = app.get("/api/triage/stats?ssr=1").await;
    stats_ssr.assert_ok();
    let stats_json = stats_ssr.json();
    assert!(stats_json["ssr"]["tenantRowsHtml"].is_string());
    assert!(stats_json["ssr"]["topExcludedRowsHtml"].is_string());

    let hist_ssr = app.get("/api/triage/history?ssr=1").await;
    hist_ssr.assert_ok();
    let hist_json = hist_ssr.json();
    assert!(hist_json["ssr"]["cardsHtml"].is_string());

    let eval_ssr = app.get("/api/triage/evaluations?ssr=1").await;
    eval_ssr.assert_ok();
    let eval_json = eval_ssr.json();
    assert!(eval_json["ssr"]["confusionRowsHtml"].as_str().is_some_and(|s| s.contains("AI: True Positive")));

    let frag = app.get("/api/triage/fragments/evaluations-confusion").await;
    frag.assert_ok()
        .assert_header_contains("content-type", "text/html")
        .assert_see("<tr><td><strong>AI: True Positive</strong></td>");
}
