use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use fb_core::{BusFrame, DiagExchange, SimConfig};
use fb_diag::SecurityAlgo;
use fb_hub::{HubConfig, build_router, build_state, security, serve_with_listener};
use fb_sim::{Ev600Scenario, ev600_database, run_ev600_simulation};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

fn make_app_with_config(cfg: HubConfig) -> Router {
    let state = build_state(cfg).expect("build_state");
    build_router(state)
}

fn default_test_router() -> Router {
    make_app_with_config(HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    })
}

async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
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
    let bytes = to_bytes(resp.into_body(), 8 * 1024 * 1024).await.unwrap();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, parsed)
}

async fn register(router: &Router, email: &str) -> String {
    let (st, body) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/register",
        None,
        Some(json!({
            "email": email,
            "password": "test-password-99",
            "workspace_name": "EV Lab"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    body["token"].as_str().unwrap().to_string()
}

// ---------------------------------------------------------------------------
// Minimal RFC 6455 WebSocket test client over raw tokio::net::TcpStream
// ---------------------------------------------------------------------------

struct RawWsClient {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl RawWsClient {
    async fn connect(addr: std::net::SocketAddr, path: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
        let key = security::encode_base64(&security::random_bytes_32()[..16]);
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "EOF during WS handshake");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };

        let header_str = std::str::from_utf8(&buf[..header_end]).unwrap();
        assert!(
            header_str.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols, got: {header_str}"
        );
        buf.drain(..header_end);
        Self { stream, buf }
    }

    async fn send_text(&mut self, msg: &str) {
        let payload = msg.as_bytes();
        let mask = [0x37u8, 0xFA, 0x21, 0x3D];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x81); // FIN + Text opcode
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).await.unwrap();
    }

    async fn read_exact_buf(&mut self, n: usize) -> Vec<u8> {
        let mut tmp = [0u8; 4096];
        while self.buf.len() < n {
            let k = tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut tmp))
                .await
                .expect("WS read timeout")
                .expect("WS read error");
            assert!(k > 0, "WS connection closed unexpectedly");
            self.buf.extend_from_slice(&tmp[..k]);
        }
        self.buf.drain(..n).collect()
    }

    async fn recv_json(&mut self) -> Value {
        loop {
            let hdr = self.read_exact_buf(2).await;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let len_code = hdr[1] & 0x7F;
            let len: usize = match len_code {
                0..=125 => len_code as usize,
                126 => {
                    let b = self.read_exact_buf(2).await;
                    u16::from_be_bytes([b[0], b[1]]) as usize
                }
                _ => {
                    let b = self.read_exact_buf(8).await;
                    u64::from_be_bytes(b.try_into().unwrap()) as usize
                }
            };
            let mask_key = if masked {
                Some(self.read_exact_buf(4).await)
            } else {
                None
            };
            let mut payload = self.read_exact_buf(len).await;
            if let Some(m) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            match opcode {
                0x1 => {
                    let text = String::from_utf8(payload).unwrap();
                    return serde_json::from_str(&text).unwrap();
                }
                0x9 => {
                    // Server ping -> ignore/loop
                    continue;
                }
                0x8 => panic!("received WS close frame"),
                _ => continue,
            }
        }
    }
}

#[tokio::test]
async fn health_endpoint_reports_engines_stripe_mode_and_buy_links() {
    let mut buy_links = BTreeMap::new();
    buy_links.insert(
        "pro".to_string(),
        "https://buy.stripe.com/test_pro".to_string(),
    );
    let router = make_app_with_config(HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        stripe_key: Some("sk_test_sandbox_mode".to_string()),
        buy_links,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    });

    let (st, body) = send_json(&router, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["version"], fb_core::FIELDBENCH_VERSION);
    assert_eq!(body["stripe_mode"], "sandbox");
    assert_eq!(body["buy_links"]["pro"], "https://buy.stripe.com/test_pro");
    let engines = body["engines"].as_array().unwrap();
    assert!(engines.iter().any(|v| v == "fb-schema"));
    assert!(engines.iter().any(|v| v == "fb-assert"));
    assert!(engines.iter().any(|v| v == "fb-hub"));

    // Unconfigured stripe_key reports "unconfigured"
    let unconf = default_test_router();
    let (st, body) = send_json(&unconf, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["stripe_mode"], "unconfigured");
}

#[tokio::test]
async fn full_workflow_schema_lint_sched_blf_trace_assert_and_share() {
    let router = default_test_router();
    let token = register(&router, "hil@ev600.dev").await;

    // 1. Create project
    let (st, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "EV-600 Bench", "description": "Powertrain HIL" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let prj_id = prj["id"].as_str().unwrap().to_string();

    // 2. Upload EV-600 DBC schema
    let ev_db = ev600_database();
    let dbc_text = fb_schema::write_dbc(&ev_db);
    let (st, sch) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/schemas"),
        Some(&token),
        Some(json!({ "filename": "ev600.dbc", "content": dbc_text })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(sch["format"], "dbc");
    assert_eq!(sch["msg_count"], 12);
    assert!(sch["sig_count"].as_i64().unwrap() >= 80);
    assert_eq!(sch["lint_errors"], 0);
    assert!(sch["schedulability"].is_array());
    let sch_id = sch["id"].as_str().unwrap().to_string();

    // Fetch schema back
    let (st, sch_get) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/schemas/{sch_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sch_get["filename"], "ev600.dbc");

    // 3. Simulate EV-600 frames and encode as binary BLF trace
    let sim = run_ev600_simulation(
        Ev600Scenario::NormalDriveCycle,
        SimConfig {
            duration_ms: 500,
            ..SimConfig::default()
        },
    )
    .unwrap();
    let blf_bytes = fb_codec::write_blf(&sim.frames).unwrap();
    let blf_b64 = security::encode_base64(&blf_bytes);

    let (st, trc) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/traces"),
        Some(&token),
        Some(json!({
            "filename": "ev600_normal.blf",
            "content_b64": blf_b64,
            "schema_id": sch_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(trc["format"], "blf");
    assert!(trc["frame_count"].as_i64().unwrap() > 100);
    assert!(trc["duration_ns"].as_i64().unwrap() > 0);
    let trc_id = trc["id"].as_str().unwrap().to_string();
    let share_token = trc["share_token"].as_str().unwrap().to_string();
    assert_eq!(trc["share_url"], format!("/share/{share_token}"));

    // Fetch trace back
    let (st, trc_get) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/traces/{trc_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(trc_get["filename"], "ev600_normal.blf");

    // 4. Execute STL assertion suite against stored trace + schema
    let fbt = r#"suite "EV-600 HIL Smoke"
assert "Pack Temp Ceiling" [unit="degC", severity="critical"]:
  always (BMS_PackStatus.PackTemp <= 60.0)
assert "HV Voltage Nominal" [unit="V"]:
  always (BMS_PackStatus.PackVoltage >= 500.0 and BMS_PackStatus.PackVoltage <= 700.0)
assert "Bus Load Under 70%":
  always (bus_load(0) < 70)
"#;
    let (st, run_body) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        Some(&token),
        Some(json!({
            "project_id": prj_id,
            "trace_id": trc_id,
            "schema_id": sch_id,
            "fbt_source": fbt,
            "dt_ms": 10.0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "assert run failed: {run_body}");
    assert!(run_body["run_id"].as_str().unwrap().starts_with("run_"));
    assert_eq!(run_body["report"]["passed"], 3);
    assert_eq!(run_body["report"]["failed"], 0);
    assert!(
        run_body["junit_xml"]
            .as_str()
            .unwrap()
            .contains("<testsuite")
    );
    assert!(run_body["sarif_json"].as_str().unwrap().contains("2.1.0"));
    assert!(
        run_body["html_report"]
            .as_str()
            .unwrap()
            .contains("EV-600 HIL Smoke")
    );

    // 5. Project detail lists schema, trace, and assertion run
    let (st, prj_detail) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/projects/{prj_id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prj_detail["schemas"].as_array().unwrap().len(), 1);
    assert_eq!(prj_detail["traces"].as_array().unwrap().len(), 1);
    assert_eq!(prj_detail["assertion_runs"].as_array().unwrap().len(), 1);

    // 6. Public JSON & HTML share permalink show trace & PASS badge
    let (st, share_json) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/share/{share_token}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(share_json["filename"], "ev600_normal.blf");
    assert_eq!(share_json["assertion_runs"].as_array().unwrap().len(), 1);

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
    assert!(html.contains("ev600_normal.blf"));
    assert!(html.contains("EV-600 HIL Smoke"));
    assert!(html.contains("badge-pass"));
}

#[tokio::test]
async fn asc_trace_upload_without_schema_computes_bus_stats() {
    let router = default_test_router();
    let token = register(&router, "asc@example.com").await;
    let (_, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "ASC Capture" })),
    )
    .await;
    let prj_id = prj["id"].as_str().unwrap();

    let frames = vec![
        BusFrame::can(10_000_000, 0, 0x123, &[1, 2, 3, 4, 5, 6, 7, 8]),
        BusFrame::can(20_000_000, 0, 0x123, &[2, 2, 3, 4, 5, 6, 7, 8]),
        BusFrame::can(30_000_000, 0, 0x456, &[0xAA, 0xBB, 0xCC, 0xDD]),
    ];
    let asc = fb_codec::write_asc(&frames);
    let (st, trc) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/traces"),
        Some(&token),
        Some(json!({
            "filename": "capture.asc",
            "content_b64": security::encode_base64(asc.as_bytes())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(trc["format"], "asc");
    assert_eq!(trc["frame_count"], 3);
    assert_eq!(trc["stats"]["id_count"], 2);
}

#[tokio::test]
async fn inline_anonymous_assert_run_evaluates_pass_and_fail_verdicts() {
    let router = default_test_router();
    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: ECU
BO_ 256 TempMsg: 8 ECU
 SG_ TempC : 0|16@1+ (0.1,0) [0|200] "degC" Vector__XXX
"#;
    let frames = vec![
        BusFrame::can(0, 0, 0x100, &400u16.to_le_bytes()), // 40.0 C
        BusFrame::can(10_000_000, 0, 0x100, &550u16.to_le_bytes()), // 55.0 C
        BusFrame::can(20_000_000, 0, 0x100, &720u16.to_le_bytes()), // 72.0 C (violation > 60)
    ];
    let asc = fb_codec::write_asc(&frames);
    let fbt = r#"suite "Inline Thermal Check"
assert "Under 80C":
  always (TempMsg.TempC <= 80.0)
assert "Under 60C":
  always (TempMsg.TempC <= 60.0)
"#;

    let (st, body) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        None,
        Some(json!({
            "dbs_text": dbc,
            "trace_b64": security::encode_base64(asc.as_bytes()),
            "filename": "inline.asc",
            "fbt_source": fbt,
            "dt_ms": 5.0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body={body}");
    assert!(body["run_id"].is_null());
    assert_eq!(body["report"]["passed"], 1);
    assert_eq!(body["report"]["failed"], 1);
}

#[tokio::test]
async fn schema_upload_detects_bit_overlap_lint_error() {
    let router = default_test_router();
    let token = register(&router, "lint@example.com").await;
    let (_, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "Lint Test" })),
    )
    .await;
    let prj_id = prj["id"].as_str().unwrap();

    let bad_dbc = r#"VERSION ""
NS_ :
BS_:
BU_: ECU
BO_ 256 OverlapMsg: 8 ECU
 SG_ SigA : 0|16@1+ (1,0) [0|65535] "" Vector__XXX
 SG_ SigB : 8|16@1+ (1,0) [0|65535] "" Vector__XXX
"#;
    let (st, sch) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/schemas"),
        Some(&token),
        Some(json!({ "filename": "overlap.dbc", "content": bad_dbc })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(sch["lint_errors"].as_i64().unwrap() >= 1);
    assert!(!sch["lint_findings"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn invalid_inputs_return_400_on_schema_trace_and_assert() {
    let router = default_test_router();
    let token = register(&router, "badin@example.com").await;
    let (_, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "Error Handling" })),
    )
    .await;
    let prj_id = prj["id"].as_str().unwrap();

    let (st, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/schemas"),
        Some(&token),
        Some(json!({ "filename": "mystery.xyz", "content": "not a bus schema" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/traces"),
        Some(&token),
        Some(json!({ "filename": "bad.asc", "content_b64": "%%%not-base64%%%" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        None,
        Some(json!({ "fbt_source": "suite \"s\"\nassert \"a\":\n  always (1 == 1)\n" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn sim_ev600_normal_and_thermal_overload_scenarios() {
    let router = default_test_router();

    // Normal drive cycle passes EV-600 safety assertions
    let (st, normal) = send_json(
        &router,
        Method::POST,
        "/api/v1/sim/ev600",
        None,
        Some(json!({
            "scenario": "normal_drive_cycle",
            "duration_ms": 1500,
            "seed": 42
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "normal={normal}");
    assert!(normal["frame_count"].as_u64().unwrap() > 300);
    assert_eq!(normal["sample_frames"].as_array().unwrap().len(), 64);
    assert_eq!(normal["report"]["failed"], 0);
    assert!(normal["report"]["passed"].as_u64().unwrap() >= 5);

    // Thermal overload triggers Pack Thermal Ceiling violation (>60C)
    let (st, overload) = send_json(
        &router,
        Method::POST,
        "/api/v1/sim/ev600",
        None,
        Some(json!({
            "scenario": "thermal_overload",
            "duration_ms": 12000,
            "seed": 42
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        overload["report"]["failed"].as_u64().unwrap() >= 1,
        "thermal_overload should fail Pack Thermal Ceiling: {}",
        overload["report"]
    );

    // Invalid scenario rejected
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/sim/ev600",
        None,
        Some(json!({ "scenario": "warp_drive" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn diag_exchange_bms_and_inverter_uds_over_isotp() {
    let router = default_test_router();

    // 1. Read VIN (DID 0xF190) from EV-600 BMS over ISO-TP multi-frame
    let (st, body) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "bms", "hex_req": "22 F1 90", "reset": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body={body}");
    let ex: DiagExchange = serde_json::from_value(body.clone()).expect("valid DiagExchange JSON");
    assert!(ex.positive);
    assert_eq!(ex.tx_id, 0x7E4);
    assert_eq!(ex.rx_id, 0x7EC);
    assert_eq!(&ex.response[..3], &[0x62, 0xF1, 0x90]);
    assert_eq!(&ex.response[3..], b"5YJEV6000TB000600");

    // 2. Enter Extended Session (10 03)
    let (st, body) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "bms", "hex_req": "10 03" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["positive"], true);

    // 3. Request Seed level 0x01 (27 01) -> compute key -> Send Key (27 02)
    let (st, seed_body) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "bms", "hex_req": "27 01" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let seed_ex: DiagExchange = serde_json::from_value(seed_body).unwrap();
    assert!(seed_ex.positive);
    let seed = &seed_ex.response[2..];
    let key = fb_diag::XorRotateSecurityAlgo::ev600().compute_key(0x01, seed);
    let key_hex = format!("27 02 {}", fb_diag::encode_hex(&key));

    let (st, unlock_body) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "bms", "hex_req": key_hex })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unlock_body["positive"], true);

    // 4. Read DC Bus Voltage (DID 0xE001) on Inverter ECU
    let (st, inv_body) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "inverter", "hex_req": "22 E0 01" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let inv_ex: DiagExchange = serde_json::from_value(inv_body).unwrap();
    assert!(inv_ex.positive);
    assert_eq!(inv_ex.tx_id, 0x7E0);
    assert_eq!(inv_ex.rx_id, 0x7E8);

    // 5. Invalid hex & unknown ECU rejected with 400
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "bms", "hex_req": "ZZ GG" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "nonexistent", "hex_req": "10 01" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn static_dir_serves_workbench_index_alongside_api_and_legal() {
    let dir = std::env::temp_dir().join(format!("fb-hub-static-{}", security::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("index.html"),
        "<!doctype html><title>Fieldbench Workbench Bundle</title>",
    )
    .unwrap();
    std::fs::write(dir.join("bundle.js"), "console.log('fb-wasm-ready');").unwrap();

    let router = make_app_with_config(HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: Some(dir.clone()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    });

    let req = Request::builder().uri("/").body(Body::empty()).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("Fieldbench Workbench Bundle"));

    // Static asset works
    let req = Request::builder()
        .uri("/bundle.js")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Explicit API & legal routes still take precedence
    let (st, health) = send_json(&router, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["ok"], true);

    let req = Request::builder()
        .uri("/terms")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn static_dir_without_trailing_slash_redirects_permanently() {
    let dir = std::env::temp_dir().join(format!("fb-hub-slash-{}", security::random_hex(6)));
    std::fs::create_dir_all(dir.join("dbc-viewer")).unwrap();
    std::fs::write(dir.join("index.html"), "<!doctype html>").unwrap();
    std::fs::write(
        dir.join("dbc-viewer/index.html"),
        "<!doctype html><title>DBC</title>",
    )
    .unwrap();

    let router = make_app_with_config(HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: Some(dir.clone()),
        rate_limit_per_min: 0,
        ..HubConfig::default()
    });

    let req = Request::builder()
        .uri("/dbc-viewer?ref=x")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(resp.headers()[header::LOCATION], "/dbc-viewer/?ref=x");

    let req = Request::builder()
        .uri("/dbc-viewer/")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let req = Request::builder()
        .uri("/missing")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn websocket_live_streams_ticks_and_handles_ping_controls_faults_and_reset() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };

    let server = tokio::spawn(async move {
        let _ = serve_with_listener(cfg, listener).await;
    });

    let mut ws = RawWsClient::connect(addr, "/api/v1/ws/live").await;

    // 1. Receive initial live tick frame at 20 Hz
    let tick1 = ws.recv_json().await;
    assert_eq!(tick1["type"], "tick");
    assert!(tick1["sim_time_ms"].as_u64().unwrap() >= 50);
    assert!(!tick1["frames"].as_array().unwrap().is_empty());
    assert!(tick1["signals"].is_object());
    assert!(tick1["bus_load_pct"].as_f64().unwrap() > 0.0);

    // 2. Send ping -> expect pong
    ws.send_text(r#"{"cmd":"ping"}"#).await;
    let mut got_pong = false;
    for _ in 0..10 {
        let msg = ws.recv_json().await;
        if msg["type"] == "pong" {
            got_pong = true;
            break;
        }
    }
    assert!(got_pong, "expected pong response");

    // 3. Inject interactive controls + faults (accel_pedal=85, inject_crc_fault=true, inject_overheat=true)
    ws.send_text(
        r#"{"cmd":"controls","accel_pedal":85.0,"brake_pedal":0.0,"ambient_temp_c":40.0,"inject_overheat":true,"inject_crc_fault":true}"#,
    )
    .await;

    let mut saw_ack = false;
    let mut saw_faulted_tick = false;
    for _ in 0..20 {
        let msg = ws.recv_json().await;
        if msg["type"] == "ack" && msg["cmd"] == "controls" {
            saw_ack = true;
        } else if msg["type"] == "tick" {
            let accel = msg["signals"]
                .get("VCU_DriveCmd.AccelPedal")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let e2e_errs = msg["state"]["bms_e2e_errors"].as_u64().unwrap_or(0);
            let cooling_fault = msg["state"]["cooling_fault"].as_bool().unwrap_or(false);
            if accel >= 84.0 && e2e_errs > 0 && cooling_fault {
                saw_faulted_tick = true;
                break;
            }
        }
    }
    assert!(saw_ack, "expected controls ack");
    assert!(
        saw_faulted_tick,
        "expected faulted telemetry tick reflecting accel_pedal=85, cooling_fault, and bms_e2e_errors > 0"
    );

    // 4. Pause, Reset, Resume commands work cleanly
    ws.send_text(r#"{"cmd":"pause"}"#).await;
    let mut saw_paused = false;
    for _ in 0..10 {
        let msg = ws.recv_json().await;
        if msg["type"] == "status" && msg["paused"] == true {
            saw_paused = true;
            break;
        }
    }
    assert!(saw_paused);

    ws.send_text(r#"{"cmd":"reset"}"#).await;
    let mut saw_reset = false;
    for _ in 0..10 {
        let msg = ws.recv_json().await;
        if msg["type"] == "status" && msg["reset"] == true && msg["sim_time_ms"] == 0 {
            saw_reset = true;
            break;
        }
    }
    assert!(saw_reset);

    // 5. Malformed JSON command yields error packet without killing socket
    ws.send_text(r#"{"cmd":"bogus_op"}"#).await;
    let mut saw_err = false;
    for _ in 0..10 {
        let msg = ws.recv_json().await;
        if msg["type"] == "error" {
            saw_err = true;
            break;
        }
    }
    assert!(saw_err);

    server.abort();
}

#[tokio::test]
async fn project_creation_validates_empty_and_overlong_names() {
    let router = default_test_router();
    let token = register(&router, "prjval@example.com").await;

    let (st, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "   " })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let long_name = "X".repeat(250);
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": long_name })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn schema_upload_supports_kcd_and_json_formats() {
    let router = default_test_router();
    let token = register(&router, "multifmt@example.com").await;
    let (_, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "Multi-Format Schemas" })),
    )
    .await;
    let prj_id = prj["id"].as_str().unwrap();

    let ev_db = ev600_database();
    let kcd = fb_schema::write_kcd(&ev_db);
    let (st, sch_kcd) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/schemas"),
        Some(&token),
        Some(json!({ "filename": "ev600.kcd", "content": kcd })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(sch_kcd["format"], "kcd");
    assert_eq!(sch_kcd["msg_count"], 12);

    let json_db = serde_json::to_string(&ev_db).unwrap();
    let (st, sch_json) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/schemas"),
        Some(&token),
        Some(json!({ "filename": "ev600.json", "content": json_db })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(sch_json["format"], "json");
    assert_eq!(sch_json["msg_count"], 12);
}

#[tokio::test]
async fn trace_upload_supports_mf4_and_candump_formats() {
    let router = default_test_router();
    let token = register(&router, "logfmts@example.com").await;
    let (_, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "Log Formats" })),
    )
    .await;
    let prj_id = prj["id"].as_str().unwrap();

    let frames = vec![
        BusFrame::can(1_000_000, 0, 0x100, &[1, 2, 3, 4, 5, 6, 7, 8]),
        BusFrame::can(11_000_000, 0, 0x100, &[9, 2, 3, 4, 5, 6, 7, 8]),
    ];

    let mf4_bytes = fb_codec::write_mf4_can(&frames).unwrap();
    let (st, trc_mf4) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/traces"),
        Some(&token),
        Some(json!({
            "filename": "bench.mf4",
            "content_b64": security::encode_base64(&mf4_bytes)
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(trc_mf4["format"], "mf4");
    assert_eq!(trc_mf4["frame_count"], 2);

    let candump_txt = fb_codec::write_candump(&frames);
    let (st, trc_cd) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/traces"),
        Some(&token),
        Some(json!({
            "filename": "bench.log",
            "content_b64": security::encode_base64(candump_txt.as_bytes())
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(trc_cd["format"], "candump");
    assert_eq!(trc_cd["frame_count"], 2);
}

#[tokio::test]
async fn assert_run_resolves_trace_attached_schema_automatically() {
    let router = default_test_router();
    let token = register(&router, "autosch@example.com").await;
    let (_, prj) = send_json(
        &router,
        Method::POST,
        "/api/v1/projects",
        Some(&token),
        Some(json!({ "name": "Auto Schema" })),
    )
    .await;
    let prj_id = prj["id"].as_str().unwrap();

    let dbc = r#"VERSION ""
NS_ :
BS_:
BU_: VCU
BO_ 256 SpeedMsg: 8 VCU
 SG_ Kmh : 0|16@1+ (0.1,0) [0|300] "km/h" Vector__XXX
"#;
    let (_, sch) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/schemas"),
        Some(&token),
        Some(json!({ "filename": "speed.dbc", "content": dbc })),
    )
    .await;
    let sch_id = sch["id"].as_str().unwrap();

    let frames = vec![
        BusFrame::can(0, 0, 0x100, &500u16.to_le_bytes()),
        BusFrame::can(10_000_000, 0, 0x100, &850u16.to_le_bytes()),
    ];
    let asc = fb_codec::write_asc(&frames);
    let (_, trc) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/projects/{prj_id}/traces"),
        Some(&token),
        Some(json!({
            "filename": "speed.asc",
            "content_b64": security::encode_base64(asc.as_bytes()),
            "schema_id": sch_id
        })),
    )
    .await;
    let trc_id = trc["id"].as_str().unwrap();

    // Omit schema_id & dbs_text -> Hub loads trace's attached schema!
    let (st, res) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        Some(&token),
        Some(json!({
            "trace_id": trc_id,
            "fbt_source": "suite \"Auto\"\nassert \"Under 100\":\n  always (SpeedMsg.Kmh <= 100.0)\n"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "res={res}");
    assert_eq!(res["report"]["passed"], 1);
    assert_eq!(res["report"]["failed"], 0);
}

#[tokio::test]
async fn assert_run_accepts_json_suite_source() {
    let router = default_test_router();
    let frames = vec![
        BusFrame::can(0, 0, 0x100, &[0; 8]),
        BusFrame::can(10_000_000, 0, 0x100, &[0; 8]),
    ];
    let asc = fb_codec::write_asc(&frames);
    let suite_json = json!({
        "name": "JSON Suite",
        "assertions": [
            { "name": "Heartbeat Present", "formula": "frame_present(0x100)" }
        ]
    })
    .to_string();

    let (st, body) = send_json(
        &router,
        Method::POST,
        "/api/v1/assert/run",
        None,
        Some(json!({
            "trace_b64": security::encode_base64(asc.as_bytes()),
            "filename": "hb.asc",
            "fbt_source": suite_json
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["report"]["passed"], 1);
}

#[tokio::test]
async fn sim_ev600_hard_braking_regen_and_faulted_bms_crc_scenarios() {
    let router = default_test_router();

    let (st, regen) = send_json(
        &router,
        Method::POST,
        "/api/v1/sim/ev600",
        None,
        Some(json!({ "scenario": "hard_braking_regen", "duration_ms": 1000, "seed": 7 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(regen["frame_count"].as_u64().unwrap() > 200);

    let (st, crc) = send_json(
        &router,
        Method::POST,
        "/api/v1/sim/ev600",
        None,
        Some(json!({ "scenario": "faulted_bms_crc", "duration_ms": 3000, "seed": 7 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(crc["final_state"]["bms_e2e_errors"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn diag_exchange_nrc_security_access_denied_and_reset_to_default() {
    let router = default_test_router();

    // Reset BMS -> Extended session -> try WriteDID VIN (2E F1 90) without SecurityAccess unlock -> NRC 0x33!
    let (st, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "bms", "hex_req": "10 03", "reset": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, body) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({
            "ecu": "bms",
            "hex_req": "2E F1 90 31 32 33 34 35 36 37 38 39 30 31 32 33 34 35 36 37"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ex: DiagExchange = serde_json::from_value(body).unwrap();
    assert!(!ex.positive);
    assert_eq!(ex.nrc, Some(fb_core::UdsNrc::SecurityAccessDenied));

    // Reset returns to Default session (DID 0xF186 == 0x01)
    let (st, body) = send_json(
        &router,
        Method::POST,
        "/api/v1/diag/exchange",
        None,
        Some(json!({ "ecu": "bms", "hex_req": "22 F1 86", "reset": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ex: DiagExchange = serde_json::from_value(body).unwrap();
    assert!(ex.positive);
    assert_eq!(ex.response, vec![0x62, 0xF1, 0x86, 0x01]);
}

#[tokio::test]
async fn websocket_live_inverter_drop_and_bus_off_fault_injection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = HubConfig {
        db_path: PathBuf::from(":memory:"),
        static_dir: None,
        rate_limit_per_min: 0,
        ..HubConfig::default()
    };

    let server = tokio::spawn(async move {
        let _ = serve_with_listener(cfg, listener).await;
    });

    let mut ws = RawWsClient::connect(addr, "/api/v1/ws/live").await;
    let _ = ws.recv_json().await;

    ws.send_text(r#"{"cmd":"controls","inject_inverter_drop":true,"inject_bus_off":true}"#)
        .await;

    let mut saw_faults = false;
    for _ in 0..20 {
        let msg = ws.recv_json().await;
        if msg["type"] == "tick" {
            let timeouts = msg["state"]["inverter_timeouts"].as_u64().unwrap_or(0);
            let bus_offs = msg["state"]["bus_off_events"].as_u64().unwrap_or(0);
            if timeouts > 0 && bus_offs >= 1 {
                saw_faults = true;
                break;
            }
        }
    }
    assert!(
        saw_faults,
        "expected inverter_timeouts > 0 and bus_off_events >= 1 in live WS ticks"
    );

    server.abort();
}
