use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;

// Modular multi-page HTML views (each page has its own dedicated route & JS module)
const PAGE_OVERVIEW: &str = include_str!("../web/pages/overview.html");
const PAGE_SERVICES: &str = include_str!("../web/pages/services.html");
const PAGE_BLOCKED: &str = include_str!("../web/pages/blocked.html");
const PAGE_TRAFFIC: &str = include_str!("../web/pages/traffic.html");
const PAGE_DNS: &str = include_str!("../web/pages/dns.html");
const PAGE_IDS: &str = include_str!("../web/pages/ids.html");
const PAGE_DEVICES: &str = include_str!("../web/pages/devices.html");
const PAGE_SCHEDULE: &str = include_str!("../web/pages/schedule.html");
const PAGE_RULES: &str = include_str!("../web/pages/rules.html");
const PAGE_SQM: &str = include_str!("../web/pages/sqm.html");
const PAGE_AUDIT: &str = include_str!("../web/pages/audit.html");

// Modular CSS layers (tokens -> base -> components)
const CSS_TOKENS: &str = include_str!("../web/static/css/tokens.css");
const CSS_BASE: &str = include_str!("../web/static/css/base.css");
const CSS_COMPONENTS: &str = include_str!("../web/static/css/components.css");

// Modular ES Module core libraries
const JS_CORE_THEME: &str = include_str!("../web/static/js/core/theme.js");
const JS_CORE_API: &str = include_str!("../web/static/js/core/api.js");
const JS_CORE_WS: &str = include_str!("../web/static/js/core/ws.js");
const JS_CORE_UI: &str = include_str!("../web/static/js/core/ui.js");
const JS_CORE_SPARKLINE: &str = include_str!("../web/static/js/core/sparkline.js");

// Dedicated per-page ES Modules
const JS_PAGE_OVERVIEW: &str = include_str!("../web/static/js/pages/overview.js");
const JS_PAGE_SERVICES: &str = include_str!("../web/static/js/pages/services.js");
const JS_PAGE_BLOCKED: &str = include_str!("../web/static/js/pages/blocked.js");
const JS_PAGE_TRAFFIC: &str = include_str!("../web/static/js/pages/traffic.js");
const JS_PAGE_DNS: &str = include_str!("../web/static/js/pages/dns.js");
const JS_PAGE_IDS: &str = include_str!("../web/static/js/pages/ids.js");
const JS_PAGE_DEVICES: &str = include_str!("../web/static/js/pages/devices.js");
const JS_PAGE_SCHEDULE: &str = include_str!("../web/static/js/pages/schedule.js");
const JS_PAGE_RULES: &str = include_str!("../web/static/js/pages/rules.js");
const JS_PAGE_SQM: &str = include_str!("../web/static/js/pages/sqm.js");
const JS_PAGE_AUDIT: &str = include_str!("../web/static/js/pages/audit.js");

fn html(body: &'static str) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
}

fn css(body: &'static str) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        body,
    )
}

fn js(body: &'static str) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        body,
    )
}

/// Build the modular multi-page Web UI & static ES-module router.
pub fn web_router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        // Dedicated HTML pages
        .route("/", get(|| async { html(PAGE_OVERVIEW) }))
        .route("/services", get(|| async { html(PAGE_SERVICES) }))
        .route("/blocked", get(|| async { html(PAGE_BLOCKED) }))
        .route("/traffic", get(|| async { html(PAGE_TRAFFIC) }))
        .route("/dns", get(|| async { html(PAGE_DNS) }))
        .route("/ids", get(|| async { html(PAGE_IDS) }))
        .route("/devices", get(|| async { html(PAGE_DEVICES) }))
        .route("/schedule", get(|| async { html(PAGE_SCHEDULE) }))
        .route("/rules", get(|| async { html(PAGE_RULES) }))
        .route("/sqm", get(|| async { html(PAGE_SQM) }))
        .route("/audit", get(|| async { html(PAGE_AUDIT) }))
        // Modular CSS
        .route("/static/css/tokens.css", get(|| async { css(CSS_TOKENS) }))
        .route("/static/css/base.css", get(|| async { css(CSS_BASE) }))
        .route("/static/css/components.css", get(|| async { css(CSS_COMPONENTS) }))
        // Core ES Modules
        .route("/static/js/core/theme.js", get(|| async { js(JS_CORE_THEME) }))
        .route("/static/js/core/api.js", get(|| async { js(JS_CORE_API) }))
        .route("/static/js/core/ws.js", get(|| async { js(JS_CORE_WS) }))
        .route("/static/js/core/ui.js", get(|| async { js(JS_CORE_UI) }))
        .route("/static/js/core/sparkline.js", get(|| async { js(JS_CORE_SPARKLINE) }))
        // Page ES Modules
        .route("/static/js/pages/overview.js", get(|| async { js(JS_PAGE_OVERVIEW) }))
        .route("/static/js/pages/services.js", get(|| async { js(JS_PAGE_SERVICES) }))
        .route("/static/js/pages/blocked.js", get(|| async { js(JS_PAGE_BLOCKED) }))
        .route("/static/js/pages/traffic.js", get(|| async { js(JS_PAGE_TRAFFIC) }))
        .route("/static/js/pages/dns.js", get(|| async { js(JS_PAGE_DNS) }))
        .route("/static/js/pages/ids.js", get(|| async { js(JS_PAGE_IDS) }))
        .route("/static/js/pages/devices.js", get(|| async { js(JS_PAGE_DEVICES) }))
        .route("/static/js/pages/schedule.js", get(|| async { js(JS_PAGE_SCHEDULE) }))
        .route("/static/js/pages/rules.js", get(|| async { js(JS_PAGE_RULES) }))
        .route("/static/js/pages/sqm.js", get(|| async { js(JS_PAGE_SQM) }))
        .route("/static/js/pages/audit.js", get(|| async { js(JS_PAGE_AUDIT) }))
}
