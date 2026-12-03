use laravel::prelude::*;

use crate::http::handlers::assets;

pub fn routes(route: &mut Router) {
    route.any("/", assets::index);
    route.any("/index.html", assets::index);
    route.any("/css/styles.css", assets::styles_css);
    route.any("/css/tenants.css", assets::tenants_css);
    route.any("/js/app.js", assets::app_js);
    route.any("/js/triage-ui.js", assets::triage_ui_js);
    route.any("/favicon.svg", assets::favicon);
    route.any("/favicon.ico", assets::favicon);
    route.any("/healthz", assets::healthz);
    route.any("/config.js", assets::config_js);

    route.fallback(assets::web_fallback);
}
