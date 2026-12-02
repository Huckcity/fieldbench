use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use fb_core::FbError;
use fb_hub::{HubConfig, HubState, build_router, build_state, security};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

fn test_config(rate_limit_per_min: u32) -> HubConfig {
    HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        rate_limit_per_min,
        ..HubConfig::default()
    }
}

fn make_app(rate_limit_per_min: u32) -> (Arc<HubState>, Router) {
    let state = build_state(test_config(rate_limit_per_min)).expect("build_state");
    let router = build_router(state.clone());
    (state, router)
}

async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(val) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(val.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, headers, parsed)
}

async fn register_tenant(router: &Router, email: &str, password: &str, ws_name: &str) -> String {
    let (status, _, body) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/register",
        None,
        Some(json!({
            "email": email,
            "password": password,
            "workspace_name": ws_name
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register failed: {body}");
    body["token"].as_str().unwrap().to_string()
}

const SAMPLE_DBC: &str = r#"VERSION ""
NS_ :
BS_:
BU_: VCU BMS

BO_ 256 VCU_DriveCmd: 8 VCU
 SG_ AccelPedal : 0|8@1+ (0.4,0) [0|100] "%" BMS
 SG_ BrakePedal : 8|8@1+ (0.4,0) [0|100] "%" BMS
"#;

fn sample_asc_b64() -> String {
    let asc = "date Tue Dec 02 01:00:00.000 am 2026\n\
base hex  timestamps absolute\n\
no internal events logged\n\
0.001000 1 100 Rx d 8 64 00 00 00 00 00 00 00\n\
0.011000 1 100 Rx d 8 64 00 00 00 00 00 00 00\n";
    security::encode_base64(asc.as_bytes())
}

#[tokio::test]
async fn register_login_me_logout_bearer_and_cookie() {
    let (_, router) = make_app(0);

    let (status, headers, body) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/register",
        None,
        Some(json!({
            "email": "Alice@Bench.Example",
            "password": "bench-password-123",
            "workspace_name": "Alpha Powertrain"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let token = body["token"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64);
    assert_eq!(body["user"]["email"], "alice@bench.example");
    assert_eq!(body["workspace"]["name"], "Alpha Powertrain");

    let set_cookie = headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_cookie.contains("fb_session="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));

    // /me works via Bearer
    let (st, _, me_body) =
        send_json(&router, Method::GET, "/api/v1/auth/me", Some(&token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_body["user"]["email"], "alice@bench.example");

    // /me works via Cookie
    let cookie_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/auth/me")
        .header(header::COOKIE, format!("fb_session={token}"))
        .body(Body::empty())
        .unwrap();
    let cookie_resp = router.clone().oneshot(cookie_req).await.unwrap();
    assert_eq!(cookie_resp.status(), StatusCode::OK);

    // Login produces a second valid token
    let (st, _, login_body) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({
            "email": "alice@bench.example",
            "password": "bench-password-123"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token2 = login_body["token"].as_str().unwrap().to_string();
    assert_ne!(token, token2);

    // Logout revokes token immediately
    let (st, logout_hdrs, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        logout_hdrs
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // Revoked token rejected immediately
    let (st, _, _) = send_json(&router, Method::GET, "/api/v1/auth/me", Some(&token), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Independent second session still valid
    let (st, _, _) = send_json(&router, Method::GET, "/api/v1/auth/me", Some(&token2), None).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn duplicate_email_registration_returns_409() {
    let (_, router) = make_app(0);
    register_tenant(&router, "dup@example.com", "strongpass1", "WS1").await;

    let (st, _, body) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/register",
        None,
        Some(json!({
            "email": "DUP@example.com",
            "password": "strongpass2",
            "workspace_name": "WS2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["error"], "email_taken");
}

#[tokio::test]
async fn wrong_password_and_unknown_email_return_401() {
    let (_, router) = make_app(0);
    register_tenant(&router, "user@example.com", "correct-horse", "WS").await;

    let (st, _, b1) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "email": "user@example.com", "password": "wrong-password" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st2, _, b2) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "email": "nobody@example.com", "password": "wrong-password" })),
    )
    .await;
    assert_eq!(st2, StatusCode::UNAUTHORIZED);
    // Identical error message prevents user enumeration
    assert_eq!(b1["message"], b2["message"]);
}

#[tokio::test]
async fn unauthenticated_requests_rejected_401() {
    let (_, router) = make_app(0);

    for (method, path, body) in [
        (Method::GET, "/api/v1/auth/me", None),
        (Method::GET, "/api/v1/projects", None),
        (
            Method::POST,
            "/api/v1/projects",
            Some(json!({"name": "Unauth"})),
        ),
        (Method::GET, "/api/v1/projects/prj_123", None),
        (Method::GET, "/api/v1/schemas/sch_123", None),
        (Method::GET, "/api/v1/traces/trc_123", None),
        (
            Method::POST,
            "/api/v1/assert/run",
            Some(
                json!({"project_id": "prj_123", "trace_id": "trc_123", "fbt_source": "suite \"s\"\nassert \"a\":\n  always (1 == 1)\n"}),
            ),
        ),
    ] {
        let (st, _, _) = send_json(&router, method, path, None, body).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "path {path} should require auth"
        );
    }
}

#[tokio::test]
async fn tampered_bearer_and_cookie_tokens_rejected_401() {
    let (_, router) = make_app(0);
    let token = register_tenant(&router, "tamper@example.com", "password123", "WS").await;

    let mut tampered = token.clone();
    tampered.pop();
    tampered.push(if token.ends_with('a') { 'b' } else { 'a' });

    let (st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/auth/me",
        Some(&tampered),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let cookie_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/projects")
        .header(header::COOKIE, format!("fb_session={tampered}"))
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(cookie_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_token_never_stored_plaintext_in_sqlite() {
    let tmp_path = std::env::temp_dir().join(format!(
        "fb-hub-sess-test-{}.sqlite",
        security::random_hex(6)
    ));
    let cfg = HubConfig {
        db_path: tmp_path.clone(),
        static_dir: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };
    let state = build_state(cfg).unwrap();
    let router = build_router(state);

    let token = register_tenant(&router, "hashcheck@example.com", "password123", "WS").await;
    let expected_hash = security::sha256_hex(token.as_bytes());

    let conn = rusqlite::Connection::open(&tmp_path).unwrap();
    let raw_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE token_hash = ?1",
            [&token],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(raw_count, 0, "plaintext session token must never be stored");

    let hashed_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE token_hash = ?1",
            [&expected_hash],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hashed_count, 1, "SHA-256 session hash must be stored");

    let _ = std::fs::remove_file(&tmp_path);
}

#[tokio::test]
async fn strict_multi_tenant_isolation_projects_schemas_traces_and_assertions() {
    let (_, router) = make_app(0);
    let token_a = register_tenant(&router, "alice@tenant-a.io", "passA1234", "Tenant A").await;
    let token_b = register_tenant(&router, "bob@tenant-b.io", "passB1234", "Tenant B").await;

    // Tenant A creates project, schema, trace, and assertion run
    let (st, _, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token_a),
        Some(json!({ "name": "Secret EV Program", "description": "NDA" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let prj_a = prj["id"].as_str().unwrap().to_string();

    let (st, _, sch) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_a}/schemas"),
        Some(&token_a),
        Some(json!({ "filename": "secret.dbc", "content": SAMPLE_DBC })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sch_a = sch["id"].as_str().unwrap().to_string();

    let (st, _, trc) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_a}/traces"),
        Some(&token_a),
        Some(json!({
            "filename": "road_test.asc",
            "content_b64": sample_asc_b64(),
            "schema_id": sch_a
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let trc_a = trc["id"].as_str().unwrap().to_string();

    // Tenant B creates its own project so it can try cross-linking Tenant A's schema/trace
    let (st, _, prj_b_val) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token_b),
        Some(json!({ "name": "Tenant B Project" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let prj_b = prj_b_val["id"].as_str().unwrap().to_string();

    // 1. Tenant B lists projects -> sees ONLY its own project
    let (st, _, list_b) = send_json(
        &router,
        Method::GET,
        "/api/v1/projects",
        Some(&token_b),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let projs_b = list_b["projects"].as_array().unwrap();
    assert_eq!(projs_b.len(), 1);
    assert_eq!(projs_b[0]["id"], prj_b);

    // 2. Tenant B CANNOT read Tenant A's project
    let (st, _, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/projects/{prj_a}"),
        Some(&token_b),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 3. Tenant B CANNOT upload schema to Tenant A's project
    let (st, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_a}/schemas"),
        Some(&token_b),
        Some(json!({ "filename": "evil.dbc", "content": SAMPLE_DBC })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 4. Tenant B CANNOT read Tenant A's schema
    let (st, _, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/schemas/{sch_a}"),
        Some(&token_b),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 5. Tenant B CANNOT upload trace to Tenant A's project
    let (st, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_a}/traces"),
        Some(&token_b),
        Some(json!({ "filename": "evil.asc", "content_b64": sample_asc_b64() })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 6. Tenant B CANNOT attach Tenant A's schema to Tenant B's trace
    let (st, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_b}/traces"),
        Some(&token_b),
        Some(json!({
            "filename": "cross.asc",
            "content_b64": sample_asc_b64(),
            "schema_id": sch_a
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 7. Tenant B CANNOT read Tenant A's trace
    let (st, _, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/traces/{trc_a}"),
        Some(&token_b),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 8. Tenant B CANNOT run assertions against Tenant A's trace or schema or project
    let fbt = "suite \"probe\"\nassert \"a\":\n  always (VCU_DriveCmd.AccelPedal <= 100)\n";
    let (st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        Some(&token_b),
        Some(json!({
            "project_id": prj_b,
            "trace_id": trc_a,
            "fbt_source": fbt
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        Some(&token_b),
        Some(json!({
            "project_id": prj_a,
            "trace_b64": sample_asc_b64(),
            "filename": "a.asc",
            "fbt_source": fbt
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        Some(&token_b),
        Some(json!({
            "schema_id": sch_a,
            "trace_b64": sample_asc_b64(),
            "filename": "a.asc",
            "fbt_source": fbt
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rate_limiter_enforces_429_and_retry_after_header() {
    let (_, router) = make_app(5);

    for i in 0..5 {
        let (st, _, _) = send_json(&router, Method::GET, "/api/v1/health", None, None).await;
        assert_eq!(st, StatusCode::OK, "request {i} should pass");
    }

    // 6th request from same client must return 429 + Retry-After: 60 + security headers
    let (st, hdrs, body) = send_json(&router, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(hdrs.get(header::RETRY_AFTER).unwrap(), "60");
    assert_eq!(body["error"], "rate_limit_exceeded");
    assert_eq!(hdrs.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(hdrs.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");

    // Different client IP still has its own fresh bucket
    let other_ip_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/health")
        .header("x-forwarded-for", "203.0.113.9")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(other_ip_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn xss_payloads_strictly_escaped_in_share_page_and_html_report() {
    let (_, router) = make_app(0);
    let token = register_tenant(
        &router,
        "xss@example.com",
        "pass1234",
        "<script>ws()</script>",
    )
    .await;

    let (st, _, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "<script>alert('prj')</script>" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let prj_id = prj["id"].as_str().unwrap();

    let (st, _, sch) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/schemas"),
        Some(&token),
        Some(json!({ "filename": "<img src=x onerror=alert(1)>.dbc", "content": SAMPLE_DBC })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sch_id = sch["id"].as_str().unwrap();

    let (st, _, trc) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/traces"),
        Some(&token),
        Some(json!({
            "filename": "<script>alert(1)</script>.asc",
            "content_b64": sample_asc_b64(),
            "schema_id": sch_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let trc_id = trc["id"].as_str().unwrap();
    let share_token = trc["share_token"].as_str().unwrap();

    // Run assertion suite with hostile XSS suite name & assertion name
    let hostile_fbt = "suite \"<script>alert('suite')</script>\"\n\
assert \"<img src=x onerror=alert(2)>\":\n  always (VCU_DriveCmd.AccelPedal <= 100.0)\n";
    let (st, _, assert_body) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        Some(&token),
        Some(json!({
            "project_id": prj_id,
            "trace_id": trc_id,
            "schema_id": sch_id,
            "fbt_source": hostile_fbt
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let html_report = assert_body["html_report"].as_str().unwrap();
    assert!(!html_report.contains("<script>alert('suite')</script>"));
    assert!(!html_report.contains("<img src=x onerror=alert(2)>"));
    assert!(html_report.contains("&lt;script&gt;alert("));

    // Fetch public HTML share page
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/share/{share_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8(
        to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(!html.contains("<script>alert('suite')</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.asc"));
    assert!(html.contains("&lt;script&gt;alert(&#x27;suite&#x27;)&lt;/script&gt;"));
}

#[tokio::test]
async fn security_headers_asserted_on_every_route_and_error() {
    let (_, router) = make_app(0);

    for (method, uri, expected_status) in [
        (Method::GET, "/api/v1/health", StatusCode::OK),
        (Method::GET, "/terms", StatusCode::OK),
        (Method::GET, "/privacy", StatusCode::OK),
        (Method::GET, "/refunds", StatusCode::OK),
        (Method::GET, "/", StatusCode::OK),
        (Method::GET, "/api/v1/auth/me", StatusCode::UNAUTHORIZED),
        (Method::GET, "/share/nonexistent_tok", StatusCode::NOT_FOUND),
        (Method::GET, "/claim?session_id=", StatusCode::BAD_REQUEST),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), expected_status, "uri={uri}");
        let h = resp.headers();
        assert_eq!(
            h.get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff")),
            "missing nosniff on {uri}"
        );
        assert_eq!(
            h.get(header::X_FRAME_OPTIONS),
            Some(&HeaderValue::from_static("DENY")),
            "missing X-Frame-Options on {uri}"
        );
        assert_eq!(
            h.get(header::REFERRER_POLICY),
            Some(&HeaderValue::from_static("strict-origin-when-cross-origin")),
            "missing Referrer-Policy on {uri}"
        );
        assert_eq!(
            h.get("permissions-policy"),
            Some(&HeaderValue::from_static(
                "camera=(), microphone=(), geolocation=()"
            )),
            "missing Permissions-Policy on {uri}"
        );
    }
}

#[tokio::test]
async fn sql_injection_payloads_treated_literally_without_error_or_leakage() {
    let (_, router) = make_app(0);
    let legit_token = register_tenant(&router, "legit@example.com", "password123", "Legit").await;

    let (st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&legit_token),
        Some(json!({ "name": "Legit Project" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // SQL injection in login email
    let (st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({
            "email": "' OR '1'='1' --",
            "password": "' OR '1'='1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // SQL injection in project name & share lookup
    let sqli_token = register_tenant(
        &router,
        "sqli';DROP TABLE users;--@example.com",
        "password123",
        "'; DROP TABLE projects; --",
    )
    .await;
    let (st, _, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&sqli_token),
        Some(json!({ "name": "test'); DELETE FROM workspaces; --" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(prj["name"], "test'); DELETE FROM workspaces; --");

    // Share lookup with SQLi payload cleanly returns 404
    let (st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/share/%27%20OR%201%3D1%20--",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Legit user and project remain completely intact!
    let (st, _, list) = send_json(
        &router,
        Method::GET,
        "/api/v1/projects",
        Some(&legit_token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["projects"].as_array().unwrap().len(), 1);
    assert_eq!(list["projects"][0]["name"], "Legit Project");
}

#[tokio::test]
async fn live_stripe_key_guard_refuses_all_four_live_key_families() {
    let live_keys = [
        concat!("sk_", "live_", "51SecretBodyNeverEchoed1234"),
        concat!("rk_", "live_", "51RestrictedSecretBody5678"),
        concat!("pk_", "live_", "51PublishableLiveBody9012"),
        concat!("sk_org_", "live_", "51OrgSecretBody3456"),
        "  SK_LIVE_CaseInsensitiveSecret7890 ",
    ];

    for key in live_keys {
        let cfg = HubConfig {
            db_path: PathBuf::from(":memory:"),
            stripe_key: Some(key.to_string()),
            allow_live_stripe: false,
            ..HubConfig::default()
        };
        let err = match build_state(cfg) {
            Ok(_) => panic!("must refuse live key family"),
            Err(e) => e,
        };
        match err {
            FbError::License(msg) => {
                assert!(
                    !msg.contains("SecretBody"),
                    "error message must never echo secret body: {msg}"
                );
            }
            other => panic!("expected FbError::License, got {other:?}"),
        }
    }

    // Test keys succeed with allow_live_stripe = false
    for test_key in ["sk_test_12345", "rk_test_67890", "via-proxy"] {
        let cfg = HubConfig {
            db_path: PathBuf::from(":memory:"),
            stripe_key: Some(test_key.to_string()),
            allow_live_stripe: false,
            ..HubConfig::default()
        };
        assert!(build_state(cfg).is_ok(), "test key {test_key} must succeed");
    }

    // Live key succeeds ONLY when explicitly opted in with allow_live_stripe = true
    let cfg_live = HubConfig {
        db_path: PathBuf::from(":memory:"),
        stripe_key: Some(concat!("sk_", "live_", "explicit_opt_in").to_string()),
        allow_live_stripe: true,
        ..HubConfig::default()
    };
    assert!(build_state(cfg_live).is_ok());
}

#[tokio::test]
async fn share_permalink_never_exposes_workspace_or_project_ids() {
    let (_, router) = make_app(0);
    let token = register_tenant(&router, "share@example.com", "pass1234", "Private Org").await;
    let (_, _, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "Confidential Bench" })),
    )
    .await;
    let prj_id = prj["id"].as_str().unwrap();

    let (st, _, trc) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/traces"),
        Some(&token),
        Some(json!({
            "filename": "bench.asc",
            "content_b64": sample_asc_b64()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let share_token = trc["share_token"].as_str().unwrap();

    let (st, _, share) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/share/{share_token}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(share.get("workspace_id").is_none());
    assert!(share.get("project_id").is_none());
    assert!(share.get("payload_blob").is_none());
    assert_eq!(share["filename"], "bench.asc");
    assert_eq!(share["frame_count"], 2);
}

#[tokio::test]
async fn registration_validates_email_and_password_constraints() {
    let (_, router) = make_app(0);

    let (st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/register",
        None,
        Some(json!({ "email": "not-an-email", "password": "password123", "workspace_name": "W" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/register",
        None,
        Some(json!({ "email": "ok@example.com", "password": "123", "workspace_name": "W" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn body_size_limit_rejects_oversized_payload_with_413() {
    let (_, router) = make_app(0);
    // 17 MiB exceeds the 16 MiB DefaultBodyLimit
    let huge = vec![b'a'; 17 * 1024 * 1024];
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(huge))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
}

#[tokio::test]
async fn expired_session_rejected_with_401() {
    let (state, router) = make_app(0);
    let _token = register_tenant(&router, "exp@example.com", "pass1234", "Exp WS").await;

    let user = state
        .db
        .find_user_by_email("exp@example.com")
        .unwrap()
        .unwrap()
        .user;
    let expired_tok = security::random_hex(32);
    let expired_hash = security::sha256_hex(expired_tok.as_bytes());
    let past = security::now_unix_secs() - 60;
    state
        .db
        .create_session(
            &expired_hash,
            &user.id,
            &user.workspace_id,
            past,
            past - 3600,
        )
        .unwrap();

    let (st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/auth/me",
        Some(&expired_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn malformed_authorization_header_rejected_with_401() {
    let (_, router) = make_app(0);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/assert/run")
        .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "trace_b64": sample_asc_b64(),
                "filename": "a.asc",
                "fbt_source": "suite \"s\"\nassert \"a\":\n  always (1 == 1)\n"
            })
            .to_string(),
        ))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_via_cookie_invalidates_cookie_session_immediately() {
    let (_, router) = make_app(0);
    let token = register_tenant(&router, "cookielogout@example.com", "pass1234", "Cookie WS").await;

    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/logout")
        .header(header::COOKIE, format!("fb_session={token}"))
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let req_me = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/auth/me")
        .header(header::COOKIE, format!("fb_session={token}"))
        .body(Body::empty())
        .unwrap();
    let resp_me = router.clone().oneshot(req_me).await.unwrap();
    assert_eq!(resp_me.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cross_tenant_project_listing_isolated_across_three_tenants() {
    let (_, router) = make_app(0);
    let tok_a = register_tenant(&router, "a@org1.dev", "pass1234", "Org 1").await;
    let tok_b = register_tenant(&router, "b@org2.dev", "pass1234", "Org 2").await;
    let tok_c = register_tenant(&router, "c@org3.dev", "pass1234", "Org 3").await;

    let (_, _, p_a1) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&tok_a),
        Some(json!({"name": "A1"})),
    )
    .await;
    let (_, _, p_a2) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&tok_a),
        Some(json!({"name": "A2"})),
    )
    .await;
    let (_, _, p_b1) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&tok_b),
        Some(json!({"name": "B1"})),
    )
    .await;

    let (_, _, list_a) =
        send_json(&router, Method::GET, "/api/v1/projects", Some(&tok_a), None).await;
    let (_, _, list_b) =
        send_json(&router, Method::GET, "/api/v1/projects", Some(&tok_b), None).await;
    let (_, _, list_c) =
        send_json(&router, Method::GET, "/api/v1/projects", Some(&tok_c), None).await;

    assert_eq!(list_a["projects"].as_array().unwrap().len(), 2);
    assert_eq!(list_b["projects"].as_array().unwrap().len(), 1);
    assert_eq!(list_c["projects"].as_array().unwrap().len(), 0);

    for (tok, forbidden_id) in [
        (&tok_b, p_a1["id"].as_str().unwrap()),
        (&tok_c, p_a2["id"].as_str().unwrap()),
        (&tok_a, p_b1["id"].as_str().unwrap()),
    ] {
        let (st, _, _) = send_json(
            &router,
            Method::GET,
            &format!("/api/v1/projects/{forbidden_id}"),
            Some(tok),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn cross_tenant_trace_upload_cannot_reference_foreign_schema_id() {
    let (_, router) = make_app(0);
    let tok_a = register_tenant(&router, "sa@iso.dev", "pass1234", "Iso A").await;
    let tok_b = register_tenant(&router, "sb@iso.dev", "pass1234", "Iso B").await;

    let (_, _, pa) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&tok_a),
        Some(json!({"name": "PA"})),
    )
    .await;
    let (_, _, pb) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&tok_b),
        Some(json!({"name": "PB"})),
    )
    .await;
    let (_, _, sa) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{}/schemas", pa["id"].as_str().unwrap()),
        Some(&tok_a),
        Some(json!({"filename": "a.dbc", "content": SAMPLE_DBC})),
    )
    .await;

    let (st, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{}/traces", pb["id"].as_str().unwrap()),
        Some(&tok_b),
        Some(json!({
            "filename": "b.asc",
            "content_b64": sample_asc_b64(),
            "schema_id": sa["id"].as_str().unwrap()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cross_tenant_assert_run_blocks_foreign_trace_and_foreign_project() {
    let (_, router) = make_app(0);
    let tok_a = register_tenant(&router, "aa@iso.dev", "pass1234", "Iso A2").await;
    let tok_b = register_tenant(&router, "ab@iso.dev", "pass1234", "Iso B2").await;

    let (_, _, pa) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&tok_a),
        Some(json!({"name": "PA2"})),
    )
    .await;
    let (_, _, ta) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{}/traces", pa["id"].as_str().unwrap()),
        Some(&tok_a),
        Some(json!({"filename": "a.asc", "content_b64": sample_asc_b64()})),
    )
    .await;

    let (st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        Some(&tok_b),
        Some(json!({
            "trace_id": ta["id"].as_str().unwrap(),
            "fbt_source": "suite \"s\"\nassert \"a\":\n  always (1 == 1)\n"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rate_limiter_disabled_when_configured_zero() {
    let (_, router) = make_app(0);
    for _ in 0..25 {
        let (st, _, _) = send_json(&router, Method::GET, "/api/v1/health", None, None).await;
        assert_eq!(st, StatusCode::OK);
    }
}
