//! Stripe checkout single-use claim, HMAC-SHA256 webhook verification, subscription lifecycle
//! handling, and offline Ed25519 `FB1-...` licence key issuance.

use crate::HubState;
use crate::auth::OptionalAuth;
use crate::db::{NewLicenseParams, tier_rank};
use crate::legal::{LEGAL_CONTACT_EMAIL, render_chassis_page};
use crate::security::{self, escape_html};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use fb_core::{FbError, LicenseClaims, LicenseTier};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

/// Maximum tolerated clock skew / replay window for Stripe webhook `t=` timestamps (5 minutes).
pub const WEBHOOK_TOLERANCE_SECS: i64 = 300;

/// Offline subscription key validity window (365 days).
const SUBSCRIPTION_KEY_TTL_SECS: u64 = 365 * 86_400;

#[derive(Debug, Deserialize)]
pub struct ClaimQuery {
    #[serde(default)]
    pub session_id: String,
}

#[derive(Debug, Deserialize)]
pub struct ClaimPostRequest {
    pub session_id: String,
}

#[derive(Debug, Serialize)]
pub struct ClaimResult {
    pub key_id: String,
    pub license_key: String,
    pub tier: String,
    pub email: String,
    pub seats: u32,
    pub expires_at: Option<u64>,
    pub cli_command: String,
}

#[derive(Debug)]
enum ClaimError {
    BadRequest(String),
    Unconfigured(String),
    PaymentIncomplete(String),
    AlreadyClaimed,
    Upstream(StatusCode, String),
    Internal(String),
}

fn is_valid_session_id(s: &str) -> bool {
    let len = s.len();
    (4..=128).contains(&len)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn json_string_or_id(val: Option<&Value>) -> Option<String> {
    match val {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::Object(map)) => map
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

fn parse_tier_name(raw: &str) -> Option<LicenseTier> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pro" | "pro_annual" | "pro_perpetual" | "month" | "year" => Some(LicenseTier::Pro),
        "team" | "team_annual" => Some(LicenseTier::Team),
        "site" | "enterprise" | "site_annual" => Some(LicenseTier::Site),
        _ => None,
    }
}

fn tier_to_str(tier: LicenseTier) -> &'static str {
    match tier {
        LicenseTier::Free => "free",
        LicenseTier::Pro => "pro",
        LicenseTier::Team => "team",
        LicenseTier::Site => "site",
    }
}

fn default_seats_for_tier(tier: LicenseTier) -> u32 {
    match tier {
        LicenseTier::Free | LicenseTier::Pro => 1,
        LicenseTier::Team => 5,
        LicenseTier::Site => 100,
    }
}

fn resolve_tier_from_session(state: &HubState, session: &Value) -> LicenseTier {
    // 1. Explicit payment link mapping in HubConfig.stripe_plans
    if let Some(plink) = json_string_or_id(session.get("payment_link"))
        && let Some(plan_name) = state.config.stripe_plans.get(&plink)
        && let Some(tier) = parse_tier_name(plan_name)
    {
        return tier;
    }

    // 2. Line item price ID mapping in HubConfig.stripe_plans
    if let Some(items) = session
        .get("line_items")
        .and_then(|li| li.get("data"))
        .and_then(Value::as_array)
    {
        for item in items {
            if let Some(price_id) = item.get("price").and_then(|p| json_string_or_id(Some(p)))
                && let Some(plan_name) = state.config.stripe_plans.get(&price_id)
                && let Some(tier) = parse_tier_name(plan_name)
            {
                return tier;
            }
        }
    }

    // 3. Explicit metadata.tier
    if let Some(meta_tier) = session
        .get("metadata")
        .and_then(|m| m.get("tier"))
        .and_then(Value::as_str)
        && let Some(tier) = parse_tier_name(meta_tier)
    {
        return tier;
    }

    // 4. Amount heuristic (minor units: $6,900 = 690000, $1,990 = 199000, else Pro)
    if let Some(amount) = session.get("amount_total").and_then(Value::as_u64) {
        if amount >= 500_000 {
            return LicenseTier::Site;
        }
        if amount >= 150_000 {
            return LicenseTier::Team;
        }
    }

    LicenseTier::Pro
}

fn extract_stripe_error_message(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(msg) = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
    {
        return msg.chars().take(300).collect();
    }
    body.chars().take(300).collect()
}

async fn perform_claim(
    state: &Arc<HubState>,
    raw_session_id: &str,
) -> Result<ClaimResult, ClaimError> {
    let session_id = raw_session_id.trim();
    if !is_valid_session_id(session_id) {
        return Err(ClaimError::BadRequest(
            "Missing or malformed checkout session_id.".to_string(),
        ));
    }

    // Fast path single-use check before even calling Stripe
    match state.db.find_license_by_session_id(session_id) {
        Ok(Some(_)) => return Err(ClaimError::AlreadyClaimed),
        Ok(None) => {}
        Err(e) => return Err(ClaimError::Internal(e.to_string())),
    }

    let stripe_key = state
        .config
        .stripe_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ClaimError::Unconfigured("Stripe billing is not configured on this Hub.".to_string())
        })?;

    // Defense-in-depth live-key check
    if fb_license::is_live_stripe_key(stripe_key) && !state.config.allow_live_stripe {
        return Err(ClaimError::Internal(
            "Blocked live Stripe key while allow_live_stripe=false.".to_string(),
        ));
    }

    let base = state.config.stripe_api_base.trim_end_matches('/');
    let url = format!(
        "{base}/v1/checkout/sessions/{}",
        urlencoding::encode(session_id)
    );

    let mut req_builder = state.http_client.get(&url).bearer_auth(stripe_key);

    // Only attach Stripe-Context (plus pinned Stripe-Version required by org keys) when non-empty
    if let Some(ctx) = state
        .config
        .stripe_context
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        req_builder = req_builder
            .header("Stripe-Context", ctx)
            .header("Stripe-Version", "2025-08-27.basil");
    }

    let resp = req_builder.send().await.map_err(|e| {
        ClaimError::Upstream(
            StatusCode::BAD_GATEWAY,
            format!("Failed to reach Stripe API: {e}"),
        )
    })?;

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();

    if !status.is_success() {
        let msg = extract_stripe_error_message(&body_text);
        let mapped = if status == reqwest::StatusCode::NOT_FOUND {
            StatusCode::NOT_FOUND
        } else if status.is_client_error() {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::BAD_GATEWAY
        };
        return Err(ClaimError::Upstream(
            mapped,
            format!("Stripe checkout lookup failed: {msg}"),
        ));
    }

    let session: Value = serde_json::from_str(&body_text).map_err(|e| {
        ClaimError::Upstream(
            StatusCode::BAD_GATEWAY,
            format!("Invalid JSON returned by Stripe API: {e}"),
        )
    })?;

    let payment_status = session
        .get("payment_status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    if payment_status != "paid" && payment_status != "no_payment_required" {
        return Err(ClaimError::PaymentIncomplete(format!(
            "Payment not completed (status: {payment_status})"
        )));
    }

    let tier = resolve_tier_from_session(state, &session);
    let tier_str = tier_to_str(tier);

    let seats = session
        .get("metadata")
        .and_then(|m| m.get("seats"))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n >= 1)
        .unwrap_or_else(|| default_seats_for_tier(tier));

    let mode = session
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("subscription");

    let now_s = security::now_unix_secs().max(0) as u64;
    let expires_at = if mode == "payment" {
        None
    } else {
        Some(now_s.saturating_add(SUBSCRIPTION_KEY_TTL_SECS))
    };

    let raw_email = session
        .get("customer_details")
        .and_then(|cd| cd.get("email"))
        .and_then(Value::as_str)
        .or_else(|| session.get("customer_email").and_then(Value::as_str))
        .or_else(|| {
            session
                .get("metadata")
                .and_then(|m| m.get("email"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let key_id = security::new_id("lic");
    let email = raw_email
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| format!("customer-{key_id}@fieldbench.dev"));

    let org = session
        .get("metadata")
        .and_then(|m| m.get("org"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let customer_id = json_string_or_id(session.get("customer"));
    let subscription_id = json_string_or_id(session.get("subscription"));

    let claims = LicenseClaims {
        key_id: key_id.clone(),
        tier,
        email: email.clone(),
        org,
        seats,
        issued_at: now_s,
        expires_at,
    };

    let license_key = fb_license::mint_license_key(&state.signing_key, &claims)
        .map_err(|e| ClaimError::Internal(format!("Failed to mint Ed25519 license key: {e}")))?;

    // Store ONLY SHA-256 hash in SQLite (never raw key!)
    let key_hash = security::sha256_hex(license_key.as_bytes());
    let now_i64 = now_s as i64;

    match state.db.insert_license(NewLicenseParams {
        id: &key_id,
        key_hash: &key_hash,
        tier: tier_str,
        email: &email,
        seats: i64::from(seats),
        stripe_session_id: Some(session_id),
        stripe_customer_id: customer_id.as_deref(),
        stripe_subscription_id: subscription_id.as_deref(),
        issued_at: now_i64,
    }) {
        Ok(()) => {}
        Err(FbError::Validation(code)) if code == "already_claimed" => {
            return Err(ClaimError::AlreadyClaimed);
        }
        Err(e) => return Err(ClaimError::Internal(e.to_string())),
    }

    let _ = state.db.log_audit(
        None,
        &email,
        "billing.claim",
        &format!("issued {tier_str} license {key_id} for checkout session {session_id}"),
        now_i64,
    );

    let cli_command = format!("fieldbench license activate {license_key}");

    Ok(ClaimResult {
        key_id,
        license_key,
        tier: tier_str.to_string(),
        email,
        seats,
        expires_at,
        cli_command,
    })
}

/// Format a Unix epoch timestamp as an ISO-8601 UTC calendar date (`YYYY-MM-DD UTC`).
fn format_utc_date(unix_secs: u64) -> String {
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02} UTC")
}

/// `GET /claim?session_id=cs_...` and `GET /claim/`
pub async fn claim_html(
    State(state): State<Arc<HubState>>,
    Query(q): Query<ClaimQuery>,
) -> Response {
    match perform_claim(&state, &q.session_id).await {
        Ok(res) => {
            let safe_key = escape_html(&res.license_key);
            let safe_cmd = escape_html(&res.cli_command);
            let safe_email = escape_html(&res.email);
            let safe_tier = escape_html(&res.tier.to_ascii_uppercase());
            let safe_id = escape_html(&res.key_id);
            let expiry_label = match res.expires_at {
                Some(exp) => format!("VALID UNTIL {}", format_utc_date(exp)),
                None => "PERPETUAL OFFLINE KEY".to_string(),
            };

            let body = format!(
                r#"<section class="card">
  <span class="badge badge-pass">LICENSE ISSUED · {safe_tier}</span>
  <h1 style="margin-top:12px">Fieldbench Offline Ed25519 License Key</h1>
  <div class="meta-bar mono">
    <span>KEY ID: {safe_id}</span>
    <span>LICENSEE: {safe_email}</span>
    <span>SEATS: {seats}</span>
    <span>{expiry_label}</span>
  </div>
  <p><strong>Save this key now (password manager or CI secret).</strong> For security, keys are displayed once on this page and Fieldbench Hub retains only a SHA-256 hash — refreshing this page will not show it again.</p>
  <h2>1. Activate in Browser Workbench (1-Click, Local Only)</h2>
  <p class="muted">The URL fragment stays inside your browser tab and is never sent to any server.</p>
  <p style="margin:12px 0 20px;display:flex;flex-wrap:wrap;gap:12px;align-items:center">
    <a class="btn" href="/#activate={safe_key}">Activate Key in Browser Workbench</a>
    <a href="/" style="color:var(--cyan)">Open Fieldbench Workbench</a>
  </p>
  <h2>2. Your Offline License Key</h2>
  <div class="code-box mono"><code id="license-key">{safe_key}</code></div>
  <h2>3. Activate in Fieldbench CLI &amp; CI</h2>
  <p class="muted">Download the native Linux, macOS, or Windows binary from <a href="https://github.com/Huckcity/fieldbench/releases/latest" style="color:var(--cyan)" rel="noopener noreferrer">GitHub Releases</a>, then activate once or export <code>FIELDBENCH_LICENSE_KEY</code> in CI:</p>
  <pre class="code-box mono"><code>{safe_cmd}</code></pre>
  <p class="muted">Verification runs 100% offline with Ed25519 — zero phone-home telemetry. Need your Stripe receipt or billing portal? <a href="https://billing.stripe.com/p/login/3cI3cwcS0c3Lbc5ceh9fW00" style="color:var(--cyan)" rel="noopener noreferrer">Manage Billing &amp; Invoices</a>.</p>
</section>"#,
                seats = res.seats,
            );
            (
                StatusCode::OK,
                Html(render_chassis_page("Claim License", "", &body)),
            )
                .into_response()
        }
        Err(ClaimError::AlreadyClaimed) => {
            let body = format!(
                r#"<section class="card">
  <span class="badge badge-amber">ALREADY CLAIMED</span>
  <h1 style="margin-top:12px">License Key Already Claimed</h1>
  <p>A Fieldbench Ed25519 license key has already been issued for this checkout session. Keys are displayed once and only a SHA-256 hash is retained on the server.</p>
  <p class="muted">If you misplaced your key, contact <a href="mailto:{email}" style="color:var(--cyan)">{email}</a> with your checkout receipt email for a reissue.</p>
  <p style="margin-top:20px"><a class="btn" href="/">Open Fieldbench Workbench</a></p>
</section>"#,
                email = LEGAL_CONTACT_EMAIL,
            );
            (
                StatusCode::CONFLICT,
                Html(render_chassis_page("Already Claimed", "", &body)),
            )
                .into_response()
        }
        Err(ClaimError::PaymentIncomplete(msg)) => {
            let safe_msg = escape_html(&msg);
            let body = format!(
                r#"<section class="card">
  <span class="badge badge-fail">PAYMENT INCOMPLETE</span>
  <h1 style="margin-top:12px">Checkout Not Paid</h1>
  <p>{safe_msg}</p>
  <p class="muted">Complete payment at Stripe Checkout before claiming your offline Ed25519 key.</p>
  <p style="margin-top:20px"><a class="btn" href="/">Return to Fieldbench</a></p>
</section>"#
            );
            (
                StatusCode::PAYMENT_REQUIRED,
                Html(render_chassis_page("Payment Incomplete", "", &body)),
            )
                .into_response()
        }
        Err(ClaimError::BadRequest(msg)) => {
            let safe_msg = escape_html(&msg);
            let body = format!(
                r#"<section class="card">
  <span class="badge badge-fail">INVALID REQUEST</span>
  <h1 style="margin-top:12px">Missing Checkout Session</h1>
  <p>{safe_msg}</p>
  <p style="margin-top:20px"><a class="btn" href="/">Return to Fieldbench</a></p>
</section>"#
            );
            (
                StatusCode::BAD_REQUEST,
                Html(render_chassis_page("Claim Error", "", &body)),
            )
                .into_response()
        }
        Err(ClaimError::Unconfigured(msg)) => {
            let safe_msg = escape_html(&msg);
            let body = format!(
                r#"<section class="card">
  <span class="badge badge-amber">BILLING UNCONFIGURED</span>
  <h1 style="margin-top:12px">Stripe Billing Unavailable</h1>
  <p>{safe_msg}</p>
</section>"#
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Html(render_chassis_page("Billing Unavailable", "", &body)),
            )
                .into_response()
        }
        Err(ClaimError::Upstream(status, msg)) => {
            let safe_msg = escape_html(&msg);
            let body = format!(
                r#"<section class="card">
  <span class="badge badge-fail">CHECKOUT LOOKUP FAILED</span>
  <h1 style="margin-top:12px">Unable to Verify Checkout Session</h1>
  <p>{safe_msg}</p>
</section>"#
            );
            (status, Html(render_chassis_page("Claim Error", "", &body))).into_response()
        }
        Err(ClaimError::Internal(msg)) => {
            let safe_msg = escape_html(&msg);
            let body = format!(
                r#"<section class="card">
  <span class="badge badge-fail">SERVER ERROR</span>
  <h1 style="margin-top:12px">License Issuance Error</h1>
  <p>{safe_msg}</p>
</section>"#
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(render_chassis_page("Server Error", "", &body)),
            )
                .into_response()
        }
    }
}

/// `POST /api/v1/billing/claim`
pub async fn claim_json(
    State(state): State<Arc<HubState>>,
    Json(req): Json<ClaimPostRequest>,
) -> Response {
    match perform_claim(&state, &req.session_id).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(ClaimError::AlreadyClaimed) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "already_claimed",
                "message": "License key already claimed for this checkout session; keys are displayed once."
            })),
        )
            .into_response(),
        Err(ClaimError::PaymentIncomplete(msg)) => (
            StatusCode::PAYMENT_REQUIRED,
            Json(json!({
                "error": "payment_not_completed",
                "message": msg
            })),
        )
            .into_response(),
        Err(ClaimError::BadRequest(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_session_id",
                "message": msg
            })),
        )
            .into_response(),
        Err(ClaimError::Unconfigured(msg)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "billing_unconfigured",
                "message": msg
            })),
        )
            .into_response(),
        Err(ClaimError::Upstream(status, msg)) => (
            status,
            Json(json!({
                "error": "stripe_api_error",
                "message": msg
            })),
        )
            .into_response(),
        Err(ClaimError::Internal(msg)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": "internal_error",
                "message": msg
            })),
        )
            .into_response(),
    }
}

/// Verify a Stripe `Stripe-Signature` header (`t=<ts>,v1=<hex_hmac_sha256>`) in constant time.
pub fn verify_stripe_signature(
    secret: &str,
    sig_header: &str,
    body: &[u8],
    now_epoch_s: i64,
    tolerance_secs: i64,
) -> Result<i64, String> {
    let mut timestamp: Option<i64> = None;
    let mut v1_sigs: Vec<Vec<u8>> = Vec::new();

    for part in sig_header.split(',') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k.trim() {
            "t" => {
                timestamp = v.trim().parse::<i64>().ok();
            }
            "v1" => {
                if let Ok(bytes) = hex::decode(v.trim())
                    && bytes.len() == 32
                {
                    v1_sigs.push(bytes);
                }
            }
            _ => {}
        }
    }

    let ts =
        timestamp.ok_or_else(|| "missing or invalid timestamp in Stripe-Signature".to_string())?;
    if v1_sigs.is_empty() {
        return Err("missing v1 signature in Stripe-Signature".to_string());
    }

    if tolerance_secs > 0 && (now_epoch_s - ts).abs() > tolerance_secs {
        return Err("Stripe-Signature timestamp outside replay tolerance window".to_string());
    }

    let mut signed_payload = Vec::with_capacity(32 + body.len());
    signed_payload.extend_from_slice(ts.to_string().as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(body);

    let expected = security::hmac_sha256(secret.as_bytes(), &signed_payload);
    let matched = v1_sigs
        .iter()
        .any(|cand| security::constant_time_eq(cand, &expected));

    if !matched {
        return Err("Stripe-Signature HMAC-SHA256 mismatch".to_string());
    }
    Ok(ts)
}

/// Compute a valid `Stripe-Signature` header string (useful for signing webhook payloads in tests).
pub fn sign_stripe_webhook(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut signed_payload = Vec::with_capacity(32 + body.len());
    signed_payload.extend_from_slice(timestamp.to_string().as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(body);
    let mac = security::hmac_sha256(secret.as_bytes(), &signed_payload);
    format!("t={timestamp},v1={}", hex::encode(mac))
}

/// `POST /api/v1/billing/webhook`
pub async fn stripe_webhook(
    State(state): State<Arc<HubState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = state
        .config
        .stripe_webhook_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "webhook_secret_unconfigured",
                "message": "Stripe webhook signing secret is not configured."
            })),
        )
            .into_response();
    };

    let Some(sig_hdr) = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "missing_signature",
                "message": "Missing Stripe-Signature header."
            })),
        )
            .into_response();
    };

    let now = security::now_unix_secs();
    if let Err(msg) = verify_stripe_signature(secret, sig_hdr, &body, now, WEBHOOK_TOLERANCE_SECS) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_signature",
                "message": msg
            })),
        )
            .into_response();
    }

    let event: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_json",
                    "message": format!("Invalid webhook payload JSON: {e}")
                })),
            )
                .into_response();
        }
    };

    // Guard against mode cross-contamination (test event reaching a live-mode Hub)
    let hub_is_live = state.config.allow_live_stripe
        && state
            .config
            .stripe_key
            .as_deref()
            .map(fb_license::is_live_stripe_key)
            .unwrap_or(false);
    if hub_is_live && event.get("livemode").and_then(Value::as_bool) == Some(false) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "livemode_mismatch",
                "message": "Rejected test-mode Stripe webhook on live-mode Hub."
            })),
        )
            .into_response();
    }

    let event_id = event
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("evt_unknown");
    let event_type = event
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let obj = event
        .get("data")
        .and_then(|d| d.get("object"))
        .unwrap_or(&Value::Null);

    let summary = format!(
        "obj_id={}",
        obj.get("id").and_then(Value::as_str).unwrap_or("-")
    );

    match state
        .db
        .record_stripe_event_if_new(event_id, event_type, now, &summary)
    {
        Ok(false) => {
            return (
                StatusCode::OK,
                Json(json!({
                    "received": true,
                    "duplicate": true,
                    "event_type": event_type
                })),
            )
                .into_response();
        }
        Ok(true) => {}
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db_error", "message": e.to_string() })),
            )
                .into_response();
        }
    }

    match event_type {
        "checkout.session.completed" => {
            let session_id = obj.get("id").and_then(Value::as_str);
            let customer_id = json_string_or_id(obj.get("customer"));
            let subscription_id = json_string_or_id(obj.get("subscription"));
            let email = obj
                .get("customer_details")
                .and_then(|cd| cd.get("email"))
                .and_then(Value::as_str)
                .or_else(|| obj.get("customer_email").and_then(Value::as_str))
                .or_else(|| {
                    obj.get("metadata")
                        .and_then(|m| m.get("email"))
                        .and_then(Value::as_str)
                })
                .map(|s| s.trim().to_ascii_lowercase());

            if let Some(sid) = session_id {
                let _ = state.db.link_checkout_session_ids(
                    sid,
                    customer_id.as_deref(),
                    subscription_id.as_deref(),
                    email.as_deref(),
                );
            }
            let _ = state.db.log_audit(
                None,
                "stripe-webhook",
                "billing.checkout_completed",
                &format!("linked session={session_id:?} sub={subscription_id:?}"),
                now,
            );
        }
        "customer.subscription.created" | "customer.subscription.updated" => {
            let sub_id = obj.get("id").and_then(Value::as_str);
            let cust_id = json_string_or_id(obj.get("customer"));
            let email = obj
                .get("metadata")
                .and_then(|m| m.get("email"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            let status = obj.get("status").and_then(Value::as_str).unwrap_or("");

            match status {
                "active" | "trialing" => {
                    let _ = state.db.apply_subscription_status(
                        sub_id,
                        cust_id.as_deref(),
                        email.as_deref(),
                        true,
                        None,
                    );
                }
                "canceled" | "unpaid" | "past_due" | "incomplete_expired" => {
                    let _ = state.db.apply_subscription_status(
                        sub_id,
                        cust_id.as_deref(),
                        email.as_deref(),
                        false,
                        Some(now),
                    );
                }
                _ => {}
            }
            let _ = state.db.log_audit(
                None,
                "stripe-webhook",
                event_type,
                &format!("sub={sub_id:?} status={status}"),
                now,
            );
        }
        "customer.subscription.deleted" => {
            let sub_id = obj.get("id").and_then(Value::as_str);
            let cust_id = json_string_or_id(obj.get("customer"));
            let email = obj
                .get("metadata")
                .and_then(|m| m.get("email"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());

            let _ = state.db.apply_subscription_status(
                sub_id,
                cust_id.as_deref(),
                email.as_deref(),
                false,
                Some(now),
            );
            let _ = state.db.log_audit(
                None,
                "stripe-webhook",
                "billing.subscription_deleted",
                &format!("revoked sub={sub_id:?} cust={cust_id:?}"),
                now,
            );
        }
        "invoice.payment_failed" => {
            let sub_id = json_string_or_id(obj.get("subscription"));
            let cust_id = json_string_or_id(obj.get("customer"));
            let email = obj
                .get("customer_email")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            let _ = state.db.log_audit(
                None,
                "stripe-webhook",
                "billing.invoice_payment_failed",
                &format!("payment failed sub={sub_id:?} cust={cust_id:?} email={email:?}"),
                now,
            );
        }
        _ => {
            let _ = state.db.log_audit(
                None,
                "stripe-webhook",
                "billing.webhook_ignored",
                &format!("recorded unhandled event_type={event_type}"),
                now,
            );
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "received": true,
            "event_type": event_type
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct BillingStatusQuery {
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

/// `GET /api/v1/billing/status?email=...` (or `?subscription_id=...` or `?session_id=...`)
pub async fn billing_status(
    State(state): State<Arc<HubState>>,
    OptionalAuth(maybe_auth): OptionalAuth,
    Query(q): Query<BillingStatusQuery>,
) -> Response {
    let email_norm = q
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| maybe_auth.as_ref().map(|a| a.user.email.clone()));

    let sub_id = q
        .subscription_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let sess_id = q
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if email_norm.is_none() && sub_id.is_none() && sess_id.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "missing_filter",
                "message": "Provide email, subscription_id, or session_id query parameter."
            })),
        )
            .into_response();
    }

    let licenses = match state
        .db
        .query_licenses(email_norm.as_deref(), sub_id, sess_id)
    {
        Ok(list) => list,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db_error", "message": e.to_string() })),
            )
                .into_response();
        }
    };

    let mut active = false;
    let mut best_rank = 0u8;
    let mut best_tier = "free".to_string();

    for lic in &licenses {
        if lic.active {
            active = true;
            let r = tier_rank(&lic.tier);
            if r > best_rank {
                best_rank = r;
                best_tier = lic.tier.clone();
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "active": active,
            "tier": best_tier,
            "licenses": licenses
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ResendRequest {
    pub email: String,
}

/// `POST /api/v1/billing/resend`
pub async fn billing_resend(
    State(state): State<Arc<HubState>>,
    Json(req): Json<ResendRequest>,
) -> Response {
    let email = req.email.trim().to_ascii_lowercase();
    if email.is_empty() || !email.contains('@') {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_email",
                "message": "Valid email address is required."
            })),
        )
            .into_response();
    }

    let licenses = state
        .db
        .query_licenses(Some(&email), None, None)
        .unwrap_or_default();
    let active_count = licenses.iter().filter(|l| l.active).count();
    let now = security::now_unix_secs();

    let _ = state.db.log_audit(
        None,
        &email,
        "billing.resend",
        &format!("resend request recorded (active_licenses={active_count})"),
        now,
    );

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "has_active_license": active_count > 0,
            "active_license_count": active_count,
            "message": format!(
                "Offline Ed25519 keys are displayed once at checkout claim and stored only as SHA-256 hashes. If you need a replacement key issued, email {LEGAL_CONTACT_EMAIL} from your billing address."
            )
        })),
    )
        .into_response()
}
