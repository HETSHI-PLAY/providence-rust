use laravel::http::middleware::{LimitBody, Timeout};
use laravel::http::{Json, Response, StatusCode};
use laravel::prelude::*;
use serde_json::json;

use crate::http::handlers::{
    auth, triage_batch24h, triage_config, triage_evaluations, triage_exclusions, triage_fragments,
    triage_groups, triage_history, triage_worker, users,
};
use crate::http::middleware::{require_admin, require_admin_if_auth_enabled, require_auth};

async fn api_fallback() -> Response {
    Response::new((
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "API endpoint not found" })),
    ))
}

pub fn routes(route: &mut Router) {
    // Public API endpoints (cross-origin handoff + session status/login/logout)
    route.get("/triage/handoff/{token}", triage_history::get_handoff);
    route.get("/auth/me", auth::me);
    route.post("/auth/login", auth::login);
    route.post("/auth/logout", auth::logout);

    // Operator endpoints (authenticated when AUTH_ENABLED=true)
    route.middleware(require_auth).group(|route| {
        route.post("/auth/password", auth::change_password);
        route.post("/auth/change-password", auth::change_password);

        // User management (Admin only)
        route.middleware(require_admin).group(|route| {
            route.get("/users", users::list);
            route.post("/users", users::create);
            route.patch("/users/{id}", users::update);
            route.delete("/users/{id}", users::destroy);
        });

        // Triage config (read allowed for signed-in operators) & connection/config mutations (Admin only)
        route.get("/triage/config", triage_config::get_config);
        route.middleware(require_admin_if_auth_enabled).group(|route| {
            route.post("/triage/config", triage_config::update_config);
            route.put("/triage/config", triage_config::update_config);
            route.post("/triage/test-wazuh", triage_config::test_wazuh);
            route.post("/triage/test-ollama", triage_config::test_ollama);
            route.post("/triage/test-diptera", triage_config::test_diptera);
            route.post("/triage/test-ip-intel", triage_config::test_ip_intel);
            route.post("/triage/test-misp", triage_config::test_misp);
            route
                .post("/triage/resolve-tenants", triage_config::resolve_tenants)
                .middleware(Timeout::none());
            route.post("/triage/reset", triage_groups::reset);
            route.post("/triage/purge", triage_groups::purge);
        });

        // Worker control, queue, stats, live feed, and SSE stream
        route
            .post("/triage/worker", triage_worker::worker_control)
            .middleware(Timeout::none());
        route.get("/triage/overview", triage_worker::overview);
        route.get("/triage/queue", triage_worker::queue);
        route.get("/triage/stats", triage_worker::stats);
        route
            .get("/triage/live", triage_worker::live)
            .middleware(Timeout::none());
        route
            .get("/triage/stream", triage_worker::stream)
            .middleware(Timeout::none());

        // Exclusion rules & suggestions
        route.get("/triage/exclusions", triage_exclusions::list);
        route.post("/triage/exclusions", triage_exclusions::create);
        route.post("/triage/exclusions/suggest", triage_exclusions::suggest);
        route
            .post("/triage/exclusions/ai-suggest", triage_exclusions::ai_suggest)
            .middleware(Timeout::none());
        route.patch("/triage/exclusions/{id}", triage_exclusions::update);
        route.delete("/triage/exclusions/{id}", triage_exclusions::destroy);

        // Active triage queue group operations
        route.get("/triage/groups/{id}", triage_groups::show);
        route.get("/triage/prescoring/dropped", triage_groups::pre_dropped_detail);
        route.get("/triage/prescoring/dedup", triage_groups::embedding_dedup_detail);
        route.get("/triage/lanes/diverted", triage_groups::diverted_group_detail);
        route.get("/triage/lanes/export", triage_groups::export_diverted_groups);
        route.post("/triage/merge", triage_groups::merge);
        route.post("/triage/split", triage_groups::split);
        route.post("/triage/remove-alerts", triage_groups::remove_alerts);
        route.post("/triage/dismiss", triage_groups::dismiss);
        route.post("/triage/verdict", triage_groups::set_verdict);
        route.post("/triage/ignore-exclude", triage_groups::ignore_exclude);
        route
            .post("/triage/enrich-ip-intel", triage_config::enrich_ip_intel)
            .middleware(Timeout::none());

        // Promote active queue groups / raw alerts to Case
        route
            .post("/triage/promote", triage_history::promote_queue)
            .middleware(LimitBody::megabytes(12));

        // Isolated 24h Batch Pull & Group Operations
        route.get("/triage/batch24h", triage_batch24h::snapshot);
        route
            .post("/triage/batch24h/run", triage_batch24h::run)
            .middleware(Timeout::none());
        route.post("/triage/batch24h/cancel", triage_batch24h::cancel);
        route.post("/triage/batch24h/clear", triage_batch24h::clear);
        route.post("/triage/batch24h/merge", triage_batch24h::merge);
        route.post("/triage/batch24h/split", triage_batch24h::split);
        route.post("/triage/batch24h/remove-alerts", triage_batch24h::remove_alerts);
        route.post("/triage/batch24h/dismiss", triage_batch24h::dismiss);
        route.post("/triage/batch24h/verdict", triage_batch24h::set_verdict);
        route.post("/triage/batch24h/ignore-exclude", triage_batch24h::ignore_exclude);
        route
            .post("/triage/batch24h/promote", triage_batch24h::promote)
            .middleware(LimitBody::megabytes(12));

        // Case history & audit fetch
        route.get("/triage/history", triage_history::list_history);
        route
            .post("/triage/history/{id}/fetch-wazuh", triage_history::fetch_history_wazuh)
            .middleware(Timeout::none());

        // AI accuracy evaluations
        route.get("/triage/evaluations", triage_evaluations::index);
        route.post("/triage/evaluations", triage_evaluations::store);
        route.delete("/triage/evaluations/{id}", triage_evaluations::destroy);

        // Server-rendered HTML fragments (Rust SSR / HTMX)
        route.get("/triage/fragments/stats-tenants", triage_fragments::stats_tenants);
        route.get("/triage/fragments/stats-excluded", triage_fragments::stats_excluded);
        route.get("/triage/fragments/history", triage_fragments::history_cards);
        route.get(
            "/triage/fragments/evaluations-models",
            triage_fragments::evaluations_models,
        );
        route.get(
            "/triage/fragments/evaluations-confusion",
            triage_fragments::evaluations_confusion,
        );
    });

    route.fallback(api_fallback);
}
