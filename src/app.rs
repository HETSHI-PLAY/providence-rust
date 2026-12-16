use std::net::{IpAddr, UdpSocket};
use std::sync::Arc;

use laravel::Application;
use laravel::config::server::Server;
use laravel::foundation::ApplicationBuilder;
use laravel::http::middleware::{ConvertEmptyStringsToNull, TrimStrings, TrustHosts};

use crate::config::ProvidenceConfig;
use crate::http::middleware::api_cors;
use crate::routes;
use crate::services::auth_store::AuthStore;
use crate::services::triage::TriageEngine;

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_services(|app| {
            let prov = app.config().section::<ProvidenceConfig>().clone();
            app.instance(Arc::new(prov.clone()));
            app.instance(TriageEngine::new(&prov));
            app.singleton(async |c| {
                let prov = c.resolve::<Arc<ProvidenceConfig>>().await?;
                let store = AuthStore::connect_from_config(&prov).await?;
                Ok(Arc::new(store))
            });
        })
        .with_routing(|routing, _| {
            routing
                .routes(routes::web::routes)
                .api(routes::api::routes);
        })
        .with_middleware(|middleware, config| {
            let prov = config.section::<ProvidenceConfig>();
            if let Err(err) = middleware.try_trust_proxies(&prov.trusted_proxies) {
                tracing::warn!(
                    error = %err,
                    proxies = ?prov.trusted_proxies,
                    "Invalid TRUSTED_PROXIES entry; falling back to loopback proxies"
                );
                middleware.trust_proxies(["127.0.0.1", "::1"]);
            }
            middleware.remove::<TrustHosts>();
            middleware.remove::<TrimStrings>();
            middleware.remove::<ConvertEmptyStringsToNull>();
            middleware.prepend(api_cors);
        })
        .booted(|app| async move {
            let auth = app.resolve::<Arc<AuthStore>>().await?;
            if auth.auth_enabled {
                match auth.ensure_default_admin().await {
                    Ok(seed) => {
                        if seed.seeded {
                            if seed.using_default_password {
                                tracing::warn!(
                                    username = seed.username.as_deref().unwrap_or("admin"),
                                    "Default admin password is active! Set ADMIN_PASSWORD_HASH (or ADMIN_PASSWORD) in .env before exposing this instance."
                                );
                            } else {
                                tracing::info!(
                                    username = seed.username.as_deref().unwrap_or("admin"),
                                    using_default_password = false,
                                    "Seeded default admin account"
                                );
                            }
                        }
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            let triage = app.resolve::<Arc<TriageEngine>>().await?;
            triage.apply_scheduler().await;

            let srv = app.config().section::<Server>();
            let lan_urls: Vec<String> = detect_lan_ipv4_addrs()
                .into_iter()
                .map(|ip| format!("http://{ip}:{}", srv.port))
                .collect();
            tracing::info!(
                bind = %format!("{}:{}", srv.host, srv.port),
                local_url = %format!("http://localhost:{}", srv.port),
                lan_urls = ?lan_urls,
                "Providence server configured"
            );
            Ok(())
        })
}

pub(crate) fn detect_lan_ipv4_addrs() -> Vec<String> {
    let mut addrs = Vec::new();
    for target in ["10.255.255.255:80", "172.16.0.1:80", "192.168.0.1:80", "8.8.8.8:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && let IpAddr::V4(ip) = local.ip()
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            let s = ip.to_string();
            if !addrs.contains(&s) {
                addrs.push(s);
            }
        }
    }
    addrs
}

pub fn create() -> Application {
    configure().create()
}
