//! **Fieldbench Multi-Tenant Team Trace Hub (`fb-hub`)**
//!
//! - Multi-tenant SQLite storage (`db`) with WAL mode, foreign keys, and strict `workspace_id` isolation
//! - Salted stretched password auth, SHA-256 hashed session tokens, token-bucket rate limiting,
//!   security headers, and strict HTML escaping (`auth`, `security`)
//! - Core REST API for projects, schemas (lint + schedulability), traces (BLF/ASC/MF4/etc. + bus stats),
//!   public read-only share permalinks, STL assertion runner (JUnit/SARIF/HTML), EV-600 twin simulation,
//!   and stateful ISO-TP UDS diagnostics (`api`)
//! - Live 20 Hz WebSocket telemetry & interactive fault-injection bridge (`ws`)
//! - Stripe checkout single-use claim, HMAC-SHA256 webhook verification, live-key guard,
//!   and offline Ed25519 `FB1-...` licence key issuance (`billing`)
//! - ALGD LTD settled legal pages (`/terms`, `/privacy`, `/refunds`) and static Workbench serving (`legal`)

pub mod api;
pub mod auth;
pub mod billing;
pub mod db;
pub mod legal;
pub mod security;
pub mod ws;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{StatusCode, Uri};
use axum::middleware;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use fb_core::{FbError, FbResult};
use fb_diag::{IsoTpEcuTransport, VirtualEcu};
use fb_license::SigningKey;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tower::ServiceExt;
use tower_http::services::ServeDir;

/// Maximum accepted HTTP request body size (16 MiB).
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Frozen configuration contract for `fb-hub` (preserved by `ws-hub` and consumed by `fb-cli`).
#[derive(Debug, Clone)]
pub struct HubConfig {
    pub bind_addr: String,
    pub db_path: PathBuf,
    pub static_dir: Option<PathBuf>,
    pub stripe_api_base: String,
    pub stripe_key: Option<String>,
    pub stripe_context: Option<String>,
    pub stripe_webhook_secret: Option<String>,
    pub allow_live_stripe: bool,
    /// Map of Stripe payment link IDs or price IDs -> tier name (`"pro"`, `"team"`, `"site"`).
    pub stripe_plans: BTreeMap<String, String>,
    /// Optional base64url 32-byte Ed25519 signing seed; defaults to sandbox key in dev/sandbox mode.
    pub signing_key_b64: Option<String>,
    /// Public buy link URLs for the landing/pricing page (sandbox or live).
    pub buy_links: BTreeMap<String, String>,
    /// Per-minute IP rate limit (0 disables for stress tests).
    pub rate_limit_per_min: u32,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8787".to_string(),
            db_path: PathBuf::from("fieldbench-hub.sqlite"),
            static_dir: Some(PathBuf::from("web/dist")),
            stripe_api_base: "https://api.stripe.com".to_string(),
            stripe_key: None,
            stripe_context: None,
            stripe_webhook_secret: None,
            allow_live_stripe: false,
            stripe_plans: BTreeMap::new(),
            signing_key_b64: None,
            buy_links: BTreeMap::new(),
            rate_limit_per_min: 240,
        }
    }
}

/// Stateful virtual ECUs exposed via `POST /api/v1/diag/exchange`.
pub struct DiagEcuPool {
    pub bms: IsoTpEcuTransport,
    pub inverter: IsoTpEcuTransport,
}

impl DiagEcuPool {
    pub fn new() -> Self {
        Self {
            bms: IsoTpEcuTransport::classic_can(VirtualEcu::ev600_bms()),
            inverter: IsoTpEcuTransport::classic_can(VirtualEcu::ev600_inverter()),
        }
    }
}

impl Default for DiagEcuPool {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared application state for the Fieldbench Team Trace Hub.
pub struct HubState {
    pub config: HubConfig,
    pub db: db::Db,
    pub signing_key: SigningKey,
    pub http_client: reqwest::Client,
    pub rate_limiter: security::RateLimiter,
    pub diag_ecus: Mutex<DiagEcuPool>,
}

pub fn hub_version() -> &'static str {
    fb_core::FIELDBENCH_VERSION
}

/// Validate configuration safety invariants (including the Stripe live-key guard) and resolve
/// the active Ed25519 licence signing key.
pub fn validate_config(config: &HubConfig) -> FbResult<SigningKey> {
    if let Some(ref key) = config.stripe_key
        && !key.trim().is_empty()
    {
        fb_license::assert_not_live_stripe_key(key, config.allow_live_stripe)?;
    }

    let signing_key = match config.signing_key_b64.as_deref().map(str::trim) {
        Some(b64) if !b64.is_empty() => fb_license::decode_signing_key_b64(b64)?,
        _ => fb_license::sandbox_signing_key(),
    };

    Ok(signing_key)
}

/// Construct a validated [`HubState`] backed by SQLite.
///
/// Refuses startup with [`FbError::License`] if any live Stripe key family
/// (`sk_live_`, `rk_live_`, `pk_live_`, `sk_org_live_`) is configured while
/// `allow_live_stripe == false`.
pub fn build_state(config: HubConfig) -> FbResult<Arc<HubState>> {
    let signing_key = validate_config(&config)?;
    let db = db::Db::open(&config.db_path)?;
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| FbError::Transport(format!("failed to construct HTTP client: {e}")))?;
    let rate_limiter = security::RateLimiter::new(config.rate_limit_per_min);

    Ok(Arc::new(HubState {
        config,
        db,
        signing_key,
        http_client,
        rate_limiter,
        diag_ecus: Mutex::new(DiagEcuPool::new()),
    }))
}

async fn fallback_root_page() -> Html<String> {
    let body = format!(
        r#"<section class="card">
  <span class="badge badge-pass">HUB ONLINE · v{ver}</span>
  <h1 style="margin-top:12px">Fieldbench Team Trace Hub</h1>
  <p>Multi-tenant CAN/CAN-FD trace archive, live EV-600 WebSocket telemetry, STL assertion compliance runner, and offline Ed25519 licensing.</p>
  <div class="meta-bar mono">
    <span>API: /api/v1/health</span>
    <span>LIVE WS: /api/v1/ws/live</span>
    <span>CLAIM: /claim?session_id=...</span>
  </div>
  <p class="muted">Mount a built Workbench bundle with <code>fieldbench serve --static web/dist</code>.</p>
</section>"#,
        ver = hub_version()
    );
    Html(legal::render_chassis_page("Team Trace Hub", "", &body))
}

/// Branded 404 for any path no route or static file answers. API paths get the JSON error
/// shape the rest of `/api/v1` uses; everything else gets the chassis page with links back in,
/// instead of an empty body.
async fn not_found_page(uri: Uri) -> Response {
    if uri.path().starts_with("/api/") {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({
                "error": "not_found",
                "message": "No such API route."
            })),
        )
            .into_response();
    }
    let body = r#"<section class="card">
  <span class="badge badge-fail">404 · NO SUCH FRAME</span>
  <h1 style="margin-top:12px">Nothing on this ID.</h1>
  <p>That page isn't on fieldbench.dev. It may have moved, or the link was cut short.</p>
  <p><a class="btn" href="/">Open the Workbench</a></p>
  <p class="muted">Or try: <a style="color:var(--cyan)" href="/vs-vector-canoe/">Vector CANoe alternative</a> · <a style="color:var(--cyan)" href="/dbc-viewer/">DBC &amp; ARXML viewer</a> · <a style="color:var(--cyan)" href="/blf-mf4-viewer/">BLF &amp; MF4 viewer</a> · <a style="color:var(--cyan)" href="/can-ci-stl/">CAN CI with STL</a></p>
</section>"#;
    (
        StatusCode::NOT_FOUND,
        Html(legal::render_chassis_page("Page not found", "", body)),
    )
        .into_response()
}

/// Build the complete Axum [`Router`] for `state`, including REST API, live WebSocket bridge,
/// Stripe billing endpoints, ALGD LTD legal pages, optional static Workbench serving, body
/// limits, token-bucket rate limiting, and security headers.
pub fn build_router(state: Arc<HubState>) -> Router {
    let limiter = state.rate_limiter.clone();
    let static_dir = state.config.static_dir.clone().filter(|dir| dir.is_dir());

    let mut router = Router::new()
        // Health & telemetry
        .route("/api/v1/health", get(api::health))
        .route("/api/v1/ws/live", get(ws::live_ws_handler))
        // Auth
        .route("/api/v1/auth/register", post(auth::register))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        // Multi-tenant projects, schemas, traces
        .route(
            "/api/v1/projects",
            post(api::create_project).get(api::list_projects),
        )
        .route("/api/v1/projects/{id}", get(api::get_project))
        .route("/api/v1/projects/{id}/schemas", post(api::upload_schema))
        .route("/api/v1/schemas/{id}", get(api::get_schema))
        .route("/api/v1/projects/{id}/traces", post(api::upload_trace))
        .route("/api/v1/traces/{id}", get(api::get_trace))
        // Public share permalinks
        .route("/api/v1/share/{token}", get(api::get_share_json))
        .route("/share/{token}", get(api::get_share_html))
        // Analysis, simulation & diagnostics engines
        .route("/api/v1/assert/run", post(api::run_assert))
        .route("/api/v1/sim/ev600", post(api::sim_ev600))
        .route("/api/v1/diag/exchange", post(api::diag_exchange))
        // Stripe billing & Ed25519 key claim
        .route("/claim", get(billing::claim_html))
        .route("/claim/", get(billing::claim_html))
        .route("/api/v1/billing/claim", post(billing::claim_json))
        .route("/api/v1/billing/webhook", post(billing::stripe_webhook))
        .route("/api/v1/billing/status", get(billing::billing_status))
        .route("/api/v1/billing/resend", post(billing::billing_resend))
        // ALGD LTD legal pages & crawl metadata
        .route("/terms", get(legal::terms_page))
        .route("/terms/", get(legal::terms_page))
        .route("/privacy", get(legal::privacy_page))
        .route("/privacy/", get(legal::privacy_page))
        .route("/refunds", get(legal::refunds_page))
        .route("/refunds/", get(legal::refunds_page))
        .route("/robots.txt", get(robots_txt))
        .route("/sitemap.xml", get(sitemap_xml))
        .with_state(state);

    if let Some(dir) = static_dir {
        let files = ServeDir::new(dir)
            .append_index_html_on_directories(true)
            .not_found_service(axum::handler::HandlerWithoutStateExt::into_service(
                not_found_page,
            ));
        router = router.fallback_service(ServiceExt::<axum::extract::Request>::map_response(
            files,
            permanent_slash_redirect,
        ));
    } else {
        router = router
            .route("/", get(fallback_root_page))
            .fallback(not_found_page);
    }

    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            limiter,
            security::rate_limit_middleware,
        ))
        .layer(middleware::from_fn(security::security_headers_middleware))
}

/// `ServeDir` redirects a directory path without its trailing slash (`/dbc-viewer` -> `/dbc-viewer/`) with
/// a 307. Search engines read 307 as temporary and keep the slashless URL indexed beside the page, so the
/// redirect is made permanent. Nothing else under the static fallback answers 307.
fn permanent_slash_redirect<B>(mut res: axum::http::Response<B>) -> axum::http::Response<B> {
    if res.status() == axum::http::StatusCode::TEMPORARY_REDIRECT {
        *res.status_mut() = axum::http::StatusCode::MOVED_PERMANENTLY;
    }
    res
}

async fn robots_txt() -> (
    [(axum::http::header::HeaderName, &'static str); 1],
    &'static str,
) {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        "User-agent: *\nAllow: /\nSitemap: https://fieldbench.dev/sitemap.xml\n",
    )
}

async fn sitemap_xml() -> (
    [(axum::http::header::HeaderName, &'static str); 1],
    &'static str,
) {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "application/xml; charset=utf-8",
        )],
        r#"<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://fieldbench.dev/</loc></url>
  <url><loc>https://fieldbench.dev/vs-vector-canoe/</loc></url>
  <url><loc>https://fieldbench.dev/dbc-viewer/</loc></url>
  <url><loc>https://fieldbench.dev/blf-mf4-viewer/</loc></url>
  <url><loc>https://fieldbench.dev/can-ci-stl/</loc></url>
  <url><loc>https://fieldbench.dev/terms</loc></url>
  <url><loc>https://fieldbench.dev/privacy</loc></url>
  <url><loc>https://fieldbench.dev/refunds</loc></url>
</urlset>
"#,
    )
}

/// Serve the Fieldbench Hub on an already-bound [`TcpListener`] (useful for ephemeral test ports).
pub async fn serve_with_listener(config: HubConfig, listener: TcpListener) -> FbResult<()> {
    let state = build_state(config)?;
    let router = build_router(state);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|e| FbError::Transport(format!("hub server error: {e}")))
}

/// Frozen entrypoint signature implemented by `ws-hub`.
pub async fn serve(config: HubConfig) -> FbResult<()> {
    let bind_addr = config.bind_addr.clone();
    let state = build_state(config)?;
    let router = build_router(state);
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| FbError::Transport(format!("failed to bind {bind_addr}: {e}")))?;

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|e| FbError::Transport(format!("hub server error: {e}")))
}
