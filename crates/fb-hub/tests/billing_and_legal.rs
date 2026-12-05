use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use fb_core::LicenseTier;
use fb_hub::billing::sign_stripe_webhook;
use fb_hub::{HubConfig, HubState, build_router, build_state, security};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

/// Local Axum Mock Stripe API server for deterministic end-to-end checkout & header assertions.
#[derive(Default)]
struct MockStripeState {
    sessions: Mutex<BTreeMap<String, (StatusCode, Value)>>,
    recorded_headers: Mutex<Vec<BTreeMap<String, String>>>,
}

impl MockStripeState {
    fn insert(&self, id: &str, status: StatusCode, body: Value) {
        self.sessions
            .lock()
            .unwrap()
            .insert(id.to_string(), (status, body));
    }

    fn last_headers(&self) -> Option<BTreeMap<String, String>> {
        self.recorded_headers.lock().unwrap().last().cloned()
    }
}

async fn mock_get_session(
    State(st): State<Arc<MockStripeState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let mut map = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    st.recorded_headers.lock().unwrap().push(map);

    if let Some((code, body)) = st.sessions.lock().unwrap().get(&id).cloned() {
        return (code, Json(body)).into_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "error": {
                "type": "invalid_request_error",
                "message": format!("No such checkout.session: '{id}'")
            }
        })),
    )
        .into_response()
}

async fn spawn_mock_stripe() -> (String, Arc<MockStripeState>, tokio::task::JoinHandle<()>) {
    let st = Arc::new(MockStripeState::default());
    let app = Router::new()
        .route("/v1/checkout/sessions/{id}", get(mock_get_session))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), st, handle)
}

async fn spawn_hub(cfg: HubConfig) -> (String, Arc<HubState>, tokio::task::JoinHandle<()>) {
    let state = build_state(cfg).expect("build_state");
    let router = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (format!("http://{addr}"), state, handle)
}

fn extract_license_key_from_html(html: &str) -> String {
    let marker = "<code id=\"license-key\">";
    let start = html
        .find(marker)
        .expect("missing #license-key in claim HTML")
        + marker.len();
    let end = html[start..]
        .find("</code>")
        .expect("missing closing </code>")
        + start;
    html[start..end].to_string()
}

#[tokio::test]
async fn stripe_full_e2e_unpaid_claim_verify_single_use_and_webhook_cancel() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;

    // Seed unpaid and paid sessions in Mock Stripe
    stripe_mock.insert(
        "cs_test_unpaid",
        StatusCode::OK,
        json!({
            "id": "cs_test_unpaid",
            "payment_status": "unpaid",
            "mode": "subscription",
            "customer": "cus_unpaid_1",
            "customer_details": { "email": "unpaid@example.com" }
        }),
    );
    stripe_mock.insert(
        "cs_test_1",
        StatusCode::OK,
        json!({
            "id": "cs_test_1",
            "payment_status": "paid",
            "mode": "subscription",
            "customer": "cus_test_123",
            "subscription": "sub_test_123",
            "customer_details": { "email": "buyer@ev600.io" }
        }),
    );

    let webhook_secret = "whsec_test_fieldbench_secret_999";
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_mock_sandbox_key".to_string()),
        stripe_context: Some("".to_string()), // empty must NEVER be sent as header!
        stripe_webhook_secret: Some(webhook_secret.to_string()),
        allow_live_stripe: false,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };

    let (hub_base, hub_state, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    // Register a workspace for buyer@ev600.io to test workspace tier upgrade + downgrade
    let reg_resp = client
        .post(format!("{hub_base}/api/v1/auth/register"))
        .json(&json!({
            "email": "buyer@ev600.io",
            "password": "password123",
            "workspace_name": "EV600 Buyer Team"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg_json: Value = reg_resp.json().await.unwrap();
    let bearer = reg_json["token"].as_str().unwrap().to_string();
    assert_eq!(reg_json["workspace"]["tier"], "free");

    // 1. Unpaid session rejected with 402 on both /claim and /api/v1/billing/claim
    let r_unpaid_html = client
        .get(format!("{hub_base}/claim?session_id=cs_test_unpaid"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unpaid_html.status(), StatusCode::PAYMENT_REQUIRED);
    let unpaid_html = r_unpaid_html.text().await.unwrap();
    assert!(unpaid_html.contains("Payment not completed (status: unpaid)"));

    let r_unpaid_json = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_test_unpaid" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unpaid_json.status(), StatusCode::PAYMENT_REQUIRED);

    // Verify empty Stripe-Context was NOT sent
    let hdrs = stripe_mock.last_headers().unwrap();
    assert!(
        !hdrs.contains_key("stripe-context"),
        "empty Stripe-Context header must never be sent in sandbox mode"
    );
    assert_eq!(
        hdrs.get("authorization").map(String::as_str),
        Some("Bearer sk_test_mock_sandbox_key")
    );

    // 2. Paid session: GET /claim?session_id=cs_test_1 renders valid FB1-... Ed25519 key
    let r_claim = client
        .get(format!("{hub_base}/claim?session_id=cs_test_1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_claim.status(), StatusCode::OK);
    let claim_html = r_claim.text().await.unwrap();
    let key = extract_license_key_from_html(&claim_html);
    assert!(key.starts_with("FB1-"), "key={key}");
    assert!(claim_html.contains(&format!("fieldbench license activate {key}")));
    assert!(claim_html.contains("Open Fieldbench Workbench"));

    // Verify Ed25519 key offline using fb_license::verify_license_key!
    let now_u64 = security::now_unix_secs() as u64;
    let status = fb_license::verify_license_key(&key, now_u64);
    assert!(status.valid, "offline verify failed: {}", status.reason);
    assert_eq!(status.tier, LicenseTier::Pro);
    let claims = status.claims.unwrap();
    assert_eq!(claims.email, "buyer@ev600.io");
    assert_eq!(claims.seats, 1);
    assert!(claims.expires_at.is_some());

    // Workspace upgraded automatically to "pro"
    let me_resp: Value = client
        .get(format!("{hub_base}/api/v1/auth/me"))
        .bearer_auth(&bearer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me_resp["workspace"]["tier"], "pro");
    assert_eq!(me_resp["workspace"]["active"], true);

    // 3. Second claim on cs_test_1 MUST return 409 Conflict (both POST and GET)
    let r_dup_post = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_test_1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_dup_post.status(), StatusCode::CONFLICT);
    let dup_json: Value = r_dup_post.json().await.unwrap();
    assert_eq!(dup_json["error"], "already_claimed");

    let r_dup_get = client
        .get(format!("{hub_base}/claim?session_id=cs_test_1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_dup_get.status(), StatusCode::CONFLICT);
    let dup_html = r_dup_get.text().await.unwrap();
    assert!(dup_html.contains("Already Claimed"));
    assert!(!dup_html.contains("FB1-"));

    // Database stores ONLY SHA-256 hash, NOT raw key!
    assert_eq!(
        hub_state
            .db
            .count_licenses_containing_substring("FB1-")
            .unwrap(),
        0,
        "raw FB1- key must never be stored in SQLite"
    );

    // Billing status shows active Pro subscription
    let st_before: Value = client
        .get(format!(
            "{hub_base}/api/v1/billing/status?subscription_id=sub_test_123"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_before["active"], true);
    assert_eq!(st_before["tier"], "pro");

    // 4. Forged/invalid Stripe-Signature webhook returns 400 and leaves subscription active
    let cancel_payload = serde_json::to_vec(&json!({
        "id": "evt_cancel_1",
        "type": "customer.subscription.deleted",
        "data": {
            "object": {
                "id": "sub_test_123",
                "customer": "cus_test_123",
                "status": "canceled"
            }
        }
    }))
    .unwrap();
    let now_s = security::now_unix_secs();

    let forged_sig = sign_stripe_webhook("whsec_wrong_secret", now_s, &cancel_payload);
    let r_forged = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header("Stripe-Signature", forged_sig)
        .body(cancel_payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_forged.status(), StatusCode::BAD_REQUEST);

    // Missing header -> 400
    let r_missing = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .body(cancel_payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing.status(), StatusCode::BAD_REQUEST);

    // Stale replay timestamp -> 400
    let stale_sig = sign_stripe_webhook(webhook_secret, now_s - 1000, &cancel_payload);
    let r_stale = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header("Stripe-Signature", stale_sig)
        .body(cancel_payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_stale.status(), StatusCode::BAD_REQUEST);

    // Subscription MUST still be active after rejected webhooks
    let st_still: Value = client
        .get(format!(
            "{hub_base}/api/v1/billing/status?email=buyer@ev600.io"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_still["active"], true);
    assert_eq!(st_still["tier"], "pro");

    // 5. Valid HMAC-signed customer.subscription.deleted returns 200 and revokes access!
    let valid_sig = sign_stripe_webhook(webhook_secret, now_s, &cancel_payload);
    let r_cancel = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header("Stripe-Signature", valid_sig.clone())
        .body(cancel_payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_cancel.status(), StatusCode::OK);
    let cancel_json: Value = r_cancel.json().await.unwrap();
    assert_eq!(cancel_json["received"], true);
    assert_eq!(cancel_json["event_type"], "customer.subscription.deleted");

    // Billing status flipped to active: false, tier: "free"
    let st_after: Value = client
        .get(format!(
            "{hub_base}/api/v1/billing/status?subscription_id=sub_test_123"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_after["active"], false);
    assert_eq!(st_after["tier"], "free");

    // Linked workspace also downgraded to free, active: false
    let me_after: Value = client
        .get(format!("{hub_base}/api/v1/auth/me"))
        .bearer_auth(&bearer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me_after["workspace"]["tier"], "free");
    assert_eq!(me_after["workspace"]["active"], false);

    // 6. Duplicate event_id is idempotent
    let r_dup_evt = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header("Stripe-Signature", valid_sig)
        .body(cancel_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r_dup_evt.status(), StatusCode::OK);
    let dup_evt_json: Value = r_dup_evt.json().await.unwrap();
    assert_eq!(dup_evt_json["duplicate"], true);

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn stripe_tiers_perpetual_trial_context_error_and_xss_in_claim() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;

    // Perpetual Pro (mode=payment)
    stripe_mock.insert(
        "cs_perp",
        StatusCode::OK,
        json!({
            "id": "cs_perp",
            "payment_status": "paid",
            "mode": "payment",
            "customer_email": "perp@example.com"
        }),
    );

    // Team via stripe_plans payment_link mapping
    stripe_mock.insert(
        "cs_team",
        StatusCode::OK,
        json!({
            "id": "cs_team",
            "payment_status": "no_payment_required",
            "mode": "subscription",
            "payment_link": "plink_team_1",
            "customer_details": { "email": "lead@team.io" }
        }),
    );

    // Site via metadata.tier + XSS attempt in email
    stripe_mock.insert(
        "cs_site_xss",
        StatusCode::OK,
        json!({
            "id": "cs_site_xss",
            "payment_status": "paid",
            "mode": "subscription",
            "metadata": { "tier": "site", "org": "OEM Corp" },
            "customer_details": { "email": "<script>alert(1)</script>@oem.io" }
        }),
    );

    let mut plans = BTreeMap::new();
    plans.insert("plink_team_1".to_string(), "team".to_string());

    let custom_kp = fb_license::KeyPair::generate();
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_custom".to_string()),
        stripe_context: Some("acct_1UKdiKRCupACf0ZE".to_string()),
        stripe_plans: plans,
        signing_key_b64: Some(custom_kp.signing_key_b64()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };

    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();
    let now_u64 = security::now_unix_secs() as u64;

    // 1. Perpetual payment key has expires_at == None and verifies with custom pubkey
    let r_perp: Value = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_perp" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key_perp = r_perp["license_key"].as_str().unwrap();
    assert!(!fb_license::verify_license_key(key_perp, now_u64).valid);
    let verified =
        fb_license::verify_license_key_with_pubkey(key_perp, custom_kp.verifying_key(), now_u64);
    assert!(verified.valid);
    assert_eq!(verified.tier, LicenseTier::Pro);
    assert_eq!(verified.claims.unwrap().expires_at, None);

    // Verify non-empty Stripe-Context WAS sent
    let hdrs = stripe_mock.last_headers().unwrap();
    assert_eq!(
        hdrs.get("stripe-context").map(String::as_str),
        Some("acct_1UKdiKRCupACf0ZE")
    );

    // 2. Team tier via payment_link + no_payment_required status
    let r_team: Value = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_team" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_team["tier"], "team");
    assert_eq!(r_team["seats"], 5);

    // 3. Site tier via metadata + XSS escaped in HTML claim page
    let r_xss = client
        .get(format!("{hub_base}/claim?session_id=cs_site_xss"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_xss.status(), StatusCode::OK);
    let html = r_xss.text().await.unwrap();
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;@oem.io"));
    let site_key = extract_license_key_from_html(&html);
    let v_site =
        fb_license::verify_license_key_with_pubkey(&site_key, custom_kp.verifying_key(), now_u64);
    assert!(v_site.valid);
    assert_eq!(v_site.tier, LicenseTier::Site);
    assert_eq!(v_site.claims.unwrap().seats, 100);

    // 4. Missing Stripe checkout session surfaces Stripe's real error message
    let r_404 = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_does_not_exist" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_404.status(), StatusCode::NOT_FOUND);
    let body_404: Value = r_404.json().await.unwrap();
    assert!(
        body_404["message"]
            .as_str()
            .unwrap()
            .contains("No such checkout.session")
    );

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn webhook_lifecycle_updates_invoice_failed_and_resend_audit() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;
    stripe_mock.insert(
        "cs_life",
        StatusCode::OK,
        json!({
            "id": "cs_life",
            "payment_status": "paid",
            "mode": "subscription",
            "customer": "cus_life_1",
            "customer_details": { "email": "ops@fleet.io" }
        }),
    );

    let secret = "whsec_lifecycle_42";
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_life".to_string()),
        stripe_webhook_secret: Some(secret.to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, state, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();
    let now_s = security::now_unix_secs();

    // Claim session (note: subscription not yet attached)
    let claim_resp = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_life" }))
        .send()
        .await
        .unwrap();
    assert_eq!(claim_resp.status(), StatusCode::OK);

    // 1. checkout.session.completed links sub_life_99
    let evt_checkout = serde_json::to_vec(&json!({
        "id": "evt_1",
        "type": "checkout.session.completed",
        "data": { "object": { "id": "cs_life", "customer": "cus_life_1", "subscription": "sub_life_99", "customer_email": "ops@fleet.io" } }
    }))
    .unwrap();
    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header(
            "Stripe-Signature",
            sign_stripe_webhook(secret, now_s, &evt_checkout),
        )
        .body(evt_checkout)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // 2. customer.subscription.updated (past_due) -> active flips false
    let evt_past_due = serde_json::to_vec(&json!({
        "id": "evt_2",
        "type": "customer.subscription.updated",
        "data": { "object": { "id": "sub_life_99", "customer": "cus_life_1", "status": "past_due" } }
    }))
    .unwrap();
    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header(
            "Stripe-Signature",
            sign_stripe_webhook(secret, now_s, &evt_past_due),
        )
        .body(evt_past_due)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let st: Value = client
        .get(format!(
            "{hub_base}/api/v1/billing/status?subscription_id=sub_life_99"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st["active"], false);

    // 3. customer.subscription.updated (active) -> reactivates
    let evt_active = serde_json::to_vec(&json!({
        "id": "evt_3",
        "type": "customer.subscription.updated",
        "data": { "object": { "id": "sub_life_99", "customer": "cus_life_1", "status": "active" } }
    }))
    .unwrap();
    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header(
            "Stripe-Signature",
            sign_stripe_webhook(secret, now_s, &evt_active),
        )
        .body(evt_active)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let st: Value = client
        .get(format!(
            "{hub_base}/api/v1/billing/status?subscription_id=sub_life_99"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st["active"], true);
    assert_eq!(st["tier"], "pro");

    // 4. invoice.payment_failed logs audit warning
    let evt_inv_fail = serde_json::to_vec(&json!({
        "id": "evt_4",
        "type": "invoice.payment_failed",
        "data": { "object": { "id": "in_1", "subscription": "sub_life_99", "customer": "cus_life_1", "customer_email": "ops@fleet.io" } }
    }))
    .unwrap();
    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header(
            "Stripe-Signature",
            sign_stripe_webhook(secret, now_s, &evt_inv_fail),
        )
        .body(evt_inv_fail)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        state
            .db
            .count_audit_events("billing.invoice_payment_failed")
            .unwrap(),
        1
    );

    // 5. POST /api/v1/billing/resend records audit without leaking any raw key
    let resend: Value = client
        .post(format!("{hub_base}/api/v1/billing/resend"))
        .json(&json!({ "email": "ops@fleet.io" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resend["ok"], true);
    assert_eq!(resend["has_active_license"], true);
    assert!(!resend.to_string().contains("FB1-"));
    assert_eq!(state.db.count_audit_events("billing.resend").unwrap(), 1);

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn algd_legal_pages_exact_settled_terms_and_exclusions() {
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    for path in [
        "/terms",
        "/terms/",
        "/privacy",
        "/privacy/",
        "/refunds",
        "/refunds/",
    ] {
        let resp = client
            .get(format!("{hub_base}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path}");
        let html = resp.text().await.unwrap();

        // Mandatory ALGD LTD entity block & settled tokens
        assert!(html.contains("ALGD LTD"), "missing ALGD LTD on {path}");
        assert!(html.contains("NI744090"), "missing NI744090 on {path}");
        assert!(
            html.contains("121 Glencam Road, Omagh, Tyrone, BT79 7HB, United Kingdom"),
            "missing registered office on {path}"
        );
        assert!(
            html.contains("Northern Ireland"),
            "missing Northern Ireland on {path}"
        );
        assert!(
            html.contains("support@fieldbench.dev"),
            "missing support email on {path}"
        );
        assert!(
            html.contains("2026-09-28"),
            "missing effective date on {path}"
        );

        // Mandatory negative assertions: NO VAT line, NO "test mode" sentence
        assert!(!html.contains("VAT"), "must not contain VAT on {path}");
        assert!(
            !html.to_ascii_lowercase().contains("test mode"),
            "must not contain test mode on {path}"
        );
    }

    // Page-specific settled policy assertions
    let terms = client
        .get(format!("{hub_base}/terms"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(terms.contains("preceding 12 months"));
    assert!(terms.contains("30 days"));
    assert!(terms.contains("7 days"));

    let privacy = client
        .get(format!("{hub_base}/privacy"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(privacy.contains("Fly.io (US Virginia)"));
    assert!(privacy.contains("Stripe, Inc."));
    assert!(privacy.contains("fb_session"));
    assert!(privacy.contains("no analytics cookies"));
    assert!(privacy.contains("30 days"));
    assert!(privacy.contains("7 days"));

    let refunds = client
        .get(format!("{hub_base}/refunds"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(refunds.contains("14 days"));
    assert!(refunds.contains("48 hours"));
    assert!(refunds.contains("7 days"));
    assert!(refunds.contains("read-only"));

    hub_task.abort();
}

#[tokio::test]
async fn claim_rejects_missing_and_path_traversal_session_ids() {
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_key: Some("sk_test_123".to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    for bad_id in ["", "x", "../etc/passwd", "cs_1?expand=all", "cs 123"] {
        let r_post = client
            .post(format!("{hub_base}/api/v1/billing/claim"))
            .json(&json!({ "session_id": bad_id }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_post.status(),
            StatusCode::BAD_REQUEST,
            "bad_id={bad_id:?}"
        );

        let r_get = client
            .get(format!(
                "{hub_base}/claim?session_id={}",
                urlencoding::encode(bad_id)
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::BAD_REQUEST, "bad_id={bad_id:?}");
    }

    hub_task.abort();
}

#[tokio::test]
async fn claim_returns_503_when_stripe_is_unconfigured() {
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_key: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    let r_post = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_test_unconf" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_post.status(), StatusCode::SERVICE_UNAVAILABLE);

    let r_get = client
        .get(format!("{hub_base}/claim?session_id=cs_test_unconf"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_get.status(), StatusCode::SERVICE_UNAVAILABLE);

    hub_task.abort();
}

#[tokio::test]
async fn claim_trailing_slash_route_works_identically() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;
    stripe_mock.insert(
        "cs_slash",
        StatusCode::OK,
        json!({
            "id": "cs_slash",
            "payment_status": "paid",
            "mode": "payment",
            "customer_details": { "email": "slash@example.com" }
        }),
    );
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_slash".to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("{hub_base}/claim/?session_id=cs_slash"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let html = resp.text().await.unwrap();
    let key = extract_license_key_from_html(&html);
    assert!(fb_license::verify_license_key(&key, security::now_unix_secs() as u64).valid);

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn claim_resolves_team_tier_from_line_item_price_id() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;
    stripe_mock.insert(
        "cs_price_team",
        StatusCode::OK,
        json!({
            "id": "cs_price_team",
            "payment_status": "paid",
            "mode": "subscription",
            "customer_details": { "email": "price@team.dev" },
            "line_items": {
                "data": [{ "price": { "id": "price_team_annual_1990" } }]
            }
        }),
    );
    let mut plans = BTreeMap::new();
    plans.insert("price_team_annual_1990".to_string(), "team".to_string());
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_price".to_string()),
        stripe_plans: plans,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    let body: Value = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_price_team" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["tier"], "team");
    assert_eq!(body["seats"], 5);

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn claim_resolves_site_tier_from_amount_total_and_custom_metadata_seats() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;
    stripe_mock.insert(
        "cs_amt_site",
        StatusCode::OK,
        json!({
            "id": "cs_amt_site",
            "payment_status": "paid",
            "mode": "subscription",
            "amount_total": 690000,
            "customer_details": { "email": "site@oem.dev" }
        }),
    );
    stripe_mock.insert(
        "cs_custom_seats",
        StatusCode::OK,
        json!({
            "id": "cs_custom_seats",
            "payment_status": "paid",
            "mode": "subscription",
            "metadata": { "tier": "team", "seats": "12" },
            "customer_details": { "email": "seats@oem.dev" }
        }),
    );

    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_amt".to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    let b1: Value = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_amt_site" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(b1["tier"], "site");
    assert_eq!(b1["seats"], 100);

    let b2: Value = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_custom_seats" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(b2["tier"], "team");
    assert_eq!(b2["seats"], 12);
    let key = b2["license_key"].as_str().unwrap();
    let v = fb_license::verify_license_key(key, security::now_unix_secs() as u64);
    assert!(v.valid);
    assert_eq!(v.claims.unwrap().seats, 12);

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn webhook_rejects_unconfigured_secret_and_invalid_json() {
    let cfg_no_secret = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_webhook_secret: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg_no_secret).await;
    let client = reqwest::Client::new();
    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header("Stripe-Signature", "t=123,v1=00")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    hub_task.abort();

    let secret = "whsec_bad_json";
    let cfg_secret = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_webhook_secret: Some(secret.to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base2, _, hub_task2) = spawn_hub(cfg_secret).await;
    let bad_body = b"{not-valid-json";
    let sig = sign_stripe_webhook(secret, security::now_unix_secs(), bad_body);
    let r2 = client
        .post(format!("{hub_base2}/api/v1/billing/webhook"))
        .header("Stripe-Signature", sig)
        .body(bad_body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::BAD_REQUEST);
    hub_task2.abort();
}

#[tokio::test]
async fn webhook_subscription_created_trialing_and_canceled() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;
    stripe_mock.insert(
        "cs_trial",
        StatusCode::OK,
        json!({
            "id": "cs_trial",
            "payment_status": "no_payment_required",
            "mode": "subscription",
            "customer": "cus_trial_1",
            "subscription": "sub_trial_1",
            "customer_details": { "email": "trial@bench.dev" }
        }),
    );

    let secret = "whsec_trial_123";
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_trial".to_string()),
        stripe_webhook_secret: Some(secret.to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();
    let now_s = security::now_unix_secs();

    let r = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_trial" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let evt_created = serde_json::to_vec(&json!({
        "id": "evt_trial_created",
        "type": "customer.subscription.created",
        "data": { "object": { "id": "sub_trial_1", "customer": "cus_trial_1", "status": "trialing" } }
    }))
    .unwrap();
    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header(
            "Stripe-Signature",
            sign_stripe_webhook(secret, now_s, &evt_created),
        )
        .body(evt_created)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let st1: Value = client
        .get(format!(
            "{hub_base}/api/v1/billing/status?subscription_id=sub_trial_1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st1["active"], true);

    let evt_canceled = serde_json::to_vec(&json!({
        "id": "evt_trial_canceled",
        "type": "customer.subscription.updated",
        "data": { "object": { "id": "sub_trial_1", "customer": "cus_trial_1", "status": "canceled" } }
    }))
    .unwrap();
    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header(
            "Stripe-Signature",
            sign_stripe_webhook(secret, now_s, &evt_canceled),
        )
        .body(evt_canceled)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let st2: Value = client
        .get(format!(
            "{hub_base}/api/v1/billing/status?subscription_id=sub_trial_1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st2["active"], false);
    assert_eq!(st2["tier"], "free");

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn webhook_subscription_deleted_falls_back_to_customer_id_match() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;
    stripe_mock.insert(
        "cs_cust_fb",
        StatusCode::OK,
        json!({
            "id": "cs_cust_fb",
            "payment_status": "paid",
            "mode": "subscription",
            "customer": "cus_fallback_77",
            "customer_details": { "email": "fb@bench.dev" }
        }),
    );

    let secret = "whsec_cust_fb";
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_fb".to_string()),
        stripe_webhook_secret: Some(secret.to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_cust_fb" }))
        .send()
        .await
        .unwrap();

    // Webhook arrives with subscription id that was NOT stored at claim time, but matching customer id!
    let evt = serde_json::to_vec(&json!({
        "id": "evt_fb_del",
        "type": "customer.subscription.deleted",
        "data": { "object": { "id": "sub_unknown_at_claim", "customer": "cus_fallback_77", "status": "canceled" } }
    }))
    .unwrap();
    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header(
            "Stripe-Signature",
            sign_stripe_webhook(secret, security::now_unix_secs(), &evt),
        )
        .body(evt)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let st: Value = client
        .get(format!(
            "{hub_base}/api/v1/billing/status?session_id=cs_cust_fb"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st["active"], false);
    assert_eq!(st["tier"], "free");

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn billing_status_uses_auth_email_and_requires_filter_when_anonymous() {
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    // Anonymous without query params -> 400
    let r_anon = client
        .get(format!("{hub_base}/api/v1/billing/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_anon.status(), StatusCode::BAD_REQUEST);

    // Authenticated user with no query params -> defaults to their email
    let reg: Value = client
        .post(format!("{hub_base}/api/v1/auth/register"))
        .json(&json!({
            "email": "statusme@bench.dev",
            "password": "password123",
            "workspace_name": "Status WS"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = reg["token"].as_str().unwrap();

    let r_auth = client
        .get(format!("{hub_base}/api/v1/billing/status"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(r_auth.status(), StatusCode::OK);
    let body: Value = r_auth.json().await.unwrap();
    assert_eq!(body["active"], false);
    assert_eq!(body["tier"], "free");

    hub_task.abort();
}

#[tokio::test]
async fn billing_resend_validates_email_and_handles_unknown_email() {
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    let r_bad = client
        .post(format!("{hub_base}/api/v1/billing/resend"))
        .json(&json!({ "email": "invalid-email" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), StatusCode::BAD_REQUEST);

    let r_ok: Value = client
        .post(format!("{hub_base}/api/v1/billing/resend"))
        .json(&json!({ "email": "nobody@bench.dev" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_ok["ok"], true);
    assert_eq!(r_ok["has_active_license"], false);
    assert!(
        r_ok["message"]
            .as_str()
            .unwrap()
            .contains("support@fieldbench.dev")
    );

    hub_task.abort();
}

#[tokio::test]
async fn registering_after_checkout_claim_inherits_active_paid_tier() {
    let (stripe_base, stripe_mock, stripe_task) = spawn_mock_stripe().await;
    stripe_mock.insert(
        "cs_pre_reg",
        StatusCode::OK,
        json!({
            "id": "cs_pre_reg",
            "payment_status": "paid",
            "mode": "subscription",
            "metadata": { "tier": "team" },
            "customer_details": { "email": "earlybuyer@bench.dev" }
        }),
    );

    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_api_base: stripe_base,
        stripe_key: Some("sk_test_prereg".to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    // Buyer claims BEFORE creating Hub account
    let r_claim = client
        .post(format!("{hub_base}/api/v1/billing/claim"))
        .json(&json!({ "session_id": "cs_pre_reg" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_claim.status(), StatusCode::OK);

    // Then registers with same email -> workspace starts on "team" tier!
    let reg: Value = client
        .post(format!("{hub_base}/api/v1/auth/register"))
        .json(&json!({
            "email": "earlybuyer@bench.dev",
            "password": "password123",
            "workspace_name": "Early Team"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reg["workspace"]["tier"], "team");

    hub_task.abort();
    stripe_task.abort();
}

#[tokio::test]
async fn webhook_accepts_multiple_v1_signatures_during_secret_rotation() {
    let secret = "whsec_rotation_key";
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_webhook_secret: Some(secret.to_string()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    let payload = serde_json::to_vec(&json!({
        "id": "evt_rot_1",
        "type": "ping.rotation_test",
        "data": { "object": { "id": "obj_1" } }
    }))
    .unwrap();
    let now_s = security::now_unix_secs();
    let valid_hdr = sign_stripe_webhook(secret, now_s, &payload);
    // Prepend an old/other v1 signature as Stripe does during webhook secret rollover
    let rotated_hdr = format!(
        "t={now_s},v1=0000000000000000000000000000000000000000000000000000000000000000,{}",
        valid_hdr.split_once(',').unwrap().1
    );

    let r = client
        .post(format!("{hub_base}/api/v1/billing/webhook"))
        .header("Stripe-Signature", rotated_hdr)
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    hub_task.abort();
}

#[tokio::test]
async fn legal_pages_include_dark_chassis_styling_and_navigation_links() {
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let (hub_base, _, hub_task) = spawn_hub(cfg).await;
    let client = reqwest::Client::new();

    let terms = client
        .get(format!("{hub_base}/terms"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(terms.contains("#0D1014"));
    assert!(terms.contains("#F59E0B"));
    assert!(terms.contains("[hidden]{display:none!important}"));
    assert!(terms.contains("href=\"/privacy\""));
    assert!(terms.contains("href=\"/refunds\""));

    hub_task.abort();
}

#[tokio::test]
async fn unknown_paths_get_branded_404_with_and_without_static_dir() {
    let dist = std::env::temp_dir().join(format!("fb-hub-404-{}", std::process::id()));
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(dist.join("index.html"), "<!doctype html><title>wb</title>").unwrap();

    for static_dir in [Some(dist.clone()), None] {
        let cfg = HubConfig {
            db_path: PathBuf::from(":memory:"),
            static_dir,
            rate_limit_per_min: 0,
            ..HubConfig::default()
        };
        let (hub_base, _, hub_task) = spawn_hub(cfg).await;
        let client = reqwest::Client::new();

        let r = client
            .get(format!("{hub_base}/no-such-page"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let html = r.text().await.unwrap();
        assert!(html.contains("Page not found"), "branded title missing");
        assert!(
            html.contains(r#"href="/""#),
            "no link back to the Workbench"
        );

        let api = client
            .get(format!("{hub_base}/api/v1/no-such-route"))
            .send()
            .await
            .unwrap();
        assert_eq!(api.status(), StatusCode::NOT_FOUND);
        let v: Value = api.json().await.unwrap();
        assert_eq!(v["error"], "not_found");

        // Real routes and the static index still answer.
        let ok = client
            .get(format!("{hub_base}/terms"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let root = client.get(format!("{hub_base}/")).send().await.unwrap();
        assert_eq!(root.status(), StatusCode::OK);

        hub_task.abort();
    }
    let _ = std::fs::remove_dir_all(&dist);
}
