use std::sync::Arc;

use laravel::Application;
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
        .with_middleware(|middleware, _| {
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
                            tracing::info!(
                                username = seed.username.as_deref().unwrap_or("admin"),
                                using_default_password = seed.using_default_password,
                                "Seeded default admin account"
                            );
                        }
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            let triage = app.resolve::<Arc<TriageEngine>>().await?;
            triage.apply_scheduler().await;
            Ok(())
        })
}

pub fn create() -> Application {
    configure().create()
}
