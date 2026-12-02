//! Core REST API endpoints for projects, schemas, traces, public share permalinks,
//! STL assertion execution, EV-600 simulation, and ISO-TP UDS diagnostics.

use crate::HubState;
use crate::auth::{AuthContext, OptionalAuth};
use crate::db::{NewAssertionRunParams, NewSchemaParams, NewTraceParams};
use crate::legal::render_chassis_page;
use crate::security::{self, escape_html};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use fb_assert::{AssertionSpec, AssertionSuite, EvalOptions};
use fb_codec::SignalStore;
use fb_core::{
    BusDatabase, DiagExchange, FbError, LintSeverity, SignalSeries, SimConfig, TraceLog,
};
use fb_diag::DiagTransport;
use fb_sim::{Ev600Scenario, ev600_database, run_ev600_simulation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

fn api_err(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "error": code,
            "message": message.into()
        })),
    )
        .into_response()
}

/// `GET /api/v1/health`
pub async fn health(State(state): State<Arc<HubState>>) -> Response {
    let stripe_mode = match state.config.stripe_key.as_deref().map(str::trim) {
        None | Some("") => "unconfigured",
        Some(k) if fb_license::is_live_stripe_key(k) => "live",
        Some(_) => "sandbox",
    };

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "version": crate::hub_version(),
            "engines": [
                "fb-core",
                "fb-schema",
                "fb-codec",
                "fb-diag",
                "fb-sim",
                "fb-assert",
                "fb-live",
                "fb-license",
                "fb-hub"
            ],
            "stripe_mode": stripe_mode,
            "buy_links": state.config.buy_links
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct CreateProjectRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

/// `POST /api/v1/projects`
pub async fn create_project(
    State(state): State<Arc<HubState>>,
    auth: AuthContext,
    Json(req): Json<CreateProjectRequest>,
) -> Response {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 200 {
        return api_err(
            StatusCode::BAD_REQUEST,
            "invalid_name",
            "Project name must be between 1 and 200 characters.",
        );
    }
    let desc = req.description.trim();
    let id = security::new_id("prj");
    let now = security::now_unix_secs();

    match state
        .db
        .create_project(&id, &auth.workspace.id, name, desc, now)
    {
        Ok(project) => {
            let _ = state.db.log_audit(
                Some(&auth.workspace.id),
                &auth.user.id,
                "project.create",
                &format!("created project {}", project.id),
                now,
            );
            (StatusCode::CREATED, Json(project)).into_response()
        }
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    }
}

/// `GET /api/v1/projects`
pub async fn list_projects(State(state): State<Arc<HubState>>, auth: AuthContext) -> Response {
    match state.db.list_projects(&auth.workspace.id) {
        Ok(projects) => (StatusCode::OK, Json(json!({ "projects": projects }))).into_response(),
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    }
}

/// `GET /api/v1/projects/{id}`
pub async fn get_project(
    State(state): State<Arc<HubState>>,
    auth: AuthContext,
    Path(id): Path<String>,
) -> Response {
    let project = match state.db.get_project(&id, &auth.workspace.id) {
        Ok(Some(p)) => p,
        Ok(None) => return api_err(StatusCode::NOT_FOUND, "not_found", "Project not found."),
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    };

    let schemas = state
        .db
        .list_project_schemas(&project.id, &auth.workspace.id)
        .unwrap_or_default();
    let traces = state
        .db
        .list_project_traces(&project.id, &auth.workspace.id)
        .unwrap_or_default();
    let assertion_runs = state
        .db
        .list_project_assertion_runs(&project.id, &auth.workspace.id)
        .unwrap_or_default();

    (
        StatusCode::OK,
        Json(json!({
            "project": project,
            "schemas": schemas,
            "traces": traces,
            "assertion_runs": assertion_runs
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct UploadSchemaRequest {
    pub filename: String,
    pub content: String,
}

/// `POST /api/v1/projects/{id}/schemas`
pub async fn upload_schema(
    State(state): State<Arc<HubState>>,
    auth: AuthContext,
    Path(project_id): Path<String>,
    Json(req): Json<UploadSchemaRequest>,
) -> Response {
    match state.db.get_project(&project_id, &auth.workspace.id) {
        Ok(Some(_)) => {}
        Ok(None) => return api_err(StatusCode::NOT_FOUND, "not_found", "Project not found."),
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    }

    let filename = req.filename.trim();
    if filename.is_empty() || filename.len() > 256 {
        return api_err(
            StatusCode::BAD_REQUEST,
            "invalid_filename",
            "Schema filename must be between 1 and 256 characters.",
        );
    }

    let detected_fmt = fb_schema::detect_format(filename, &req.content);
    let bus_db = match fb_schema::parse_auto(filename, &req.content) {
        Ok(db) => db,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, "parse_error", e.to_string()),
    };

    let format_str = detected_fmt
        .and_then(|f| serde_json::to_value(f).ok())
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "dbc".to_string());

    let lint_findings = fb_schema::lint_database(&bus_db);
    let schedulability = fb_schema::analyze_schedulability(&bus_db);

    let msg_count = bus_db.messages.len() as i64;
    let sig_count: i64 = bus_db.messages.iter().map(|m| m.signals.len() as i64).sum();
    let lint_errors = lint_findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count() as i64;

    let lint_json = serde_json::to_string(&lint_findings).unwrap_or_else(|_| "[]".to_string());
    let sched_json = serde_json::to_string(&schedulability).unwrap_or_else(|_| "[]".to_string());

    let id = security::new_id("sch");
    let now = security::now_unix_secs();

    match state.db.insert_schema(NewSchemaParams {
        id: &id,
        project_id: &project_id,
        workspace_id: &auth.workspace.id,
        filename,
        format: &format_str,
        content: &req.content,
        msg_count,
        sig_count,
        lint_errors,
        lint_json: &lint_json,
        sched_json: &sched_json,
        created_at: now,
    }) {
        Ok(()) => {
            let _ = state.db.log_audit(
                Some(&auth.workspace.id),
                &auth.user.id,
                "schema.upload",
                &format!("uploaded schema {id} ({format_str}, {msg_count} msgs, {sig_count} sigs)"),
                now,
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "id": id,
                    "project_id": project_id,
                    "filename": filename,
                    "format": format_str,
                    "msg_count": msg_count,
                    "sig_count": sig_count,
                    "lint_errors": lint_errors,
                    "lint_findings": lint_findings,
                    "schedulability": schedulability,
                    "created_at": now
                })),
            )
                .into_response()
        }
        Err(FbError::NotFound(_)) => {
            api_err(StatusCode::NOT_FOUND, "not_found", "Project not found.")
        }
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    }
}

/// `GET /api/v1/schemas/{id}`
pub async fn get_schema(
    State(state): State<Arc<HubState>>,
    auth: AuthContext,
    Path(id): Path<String>,
) -> Response {
    match state.db.get_schema(&id, &auth.workspace.id) {
        Ok(Some(rec)) => {
            let lint_findings: Value = serde_json::from_str(&rec.lint_json).unwrap_or(json!([]));
            let schedulability: Value = serde_json::from_str(&rec.sched_json).unwrap_or(json!([]));
            (
                StatusCode::OK,
                Json(json!({
                    "id": rec.id,
                    "project_id": rec.project_id,
                    "workspace_id": rec.workspace_id,
                    "filename": rec.filename,
                    "format": rec.format,
                    "content": rec.content,
                    "msg_count": rec.msg_count,
                    "sig_count": rec.sig_count,
                    "lint_errors": rec.lint_errors,
                    "lint_findings": lint_findings,
                    "schedulability": schedulability,
                    "created_at": rec.created_at
                })),
            )
                .into_response()
        }
        Ok(None) => api_err(StatusCode::NOT_FOUND, "not_found", "Schema not found."),
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
pub struct UploadTraceRequest {
    pub filename: String,
    pub content_b64: String,
    #[serde(default)]
    pub schema_id: Option<String>,
}

/// `POST /api/v1/projects/{id}/traces`
pub async fn upload_trace(
    State(state): State<Arc<HubState>>,
    auth: AuthContext,
    Path(project_id): Path<String>,
    Json(req): Json<UploadTraceRequest>,
) -> Response {
    match state.db.get_project(&project_id, &auth.workspace.id) {
        Ok(Some(_)) => {}
        Ok(None) => return api_err(StatusCode::NOT_FOUND, "not_found", "Project not found."),
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    }

    let filename = req.filename.trim();
    if filename.is_empty() || filename.len() > 256 {
        return api_err(
            StatusCode::BAD_REQUEST,
            "invalid_filename",
            "Trace filename must be between 1 and 256 characters.",
        );
    }

    let attached_db: Option<BusDatabase> = if let Some(ref sid) = req.schema_id {
        match state.db.get_schema(sid, &auth.workspace.id) {
            Ok(Some(rec)) => match fb_schema::parse_auto(&rec.filename, &rec.content) {
                Ok(db) => Some(db),
                Err(e) => {
                    return api_err(
                        StatusCode::BAD_REQUEST,
                        "schema_parse_error",
                        format!("Attached schema failed to parse: {e}"),
                    );
                }
            },
            Ok(None) => {
                return api_err(StatusCode::NOT_FOUND, "not_found", "Schema not found.");
            }
            Err(e) => {
                return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string());
            }
        }
    } else {
        None
    };

    let bytes = match security::decode_base64(&req.content_b64) {
        Ok(b) => b,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, "invalid_base64", e),
    };

    let detected_fmt = fb_codec::logs::detect_log_format(Some(filename), &bytes);
    let trace = match fb_codec::logs::detect_and_read_log(Some(filename), &bytes) {
        Ok(t) => t,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, "trace_parse_error", e.to_string()),
    };

    let format_str = detected_fmt
        .and_then(|f| serde_json::to_value(f).ok())
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| trace.metadata.source_format.clone());

    let default_db = BusDatabase::default();
    let eval_db = attached_db.as_ref().unwrap_or(&default_db);
    let store = SignalStore::from_trace(eval_db, &trace);

    let stats_val = json!({
        "bus_stats": store.bus_stats(),
        "id_count": store.id_stats().len(),
        "id_stats": store.id_stats(),
        "decoded_signal_count": store.signal_count(),
        "channels": trace.metadata.channels
    });
    let stats_json = serde_json::to_string(&stats_val).unwrap_or_else(|_| "{}".to_string());

    let id = security::new_id("trc");
    let share_token = security::random_hex(16);
    let frame_count = trace.frames.len() as i64;
    let duration_ns = trace.metadata.duration_ns as i64;
    let now = security::now_unix_secs();

    match state.db.insert_trace(NewTraceParams {
        id: &id,
        project_id: &project_id,
        workspace_id: &auth.workspace.id,
        schema_id: req.schema_id.as_deref(),
        share_token: &share_token,
        filename,
        format: &format_str,
        frame_count,
        duration_ns,
        payload_blob: &bytes,
        stats_json: &stats_json,
        created_at: now,
    }) {
        Ok(()) => {
            let _ = state.db.log_audit(
                Some(&auth.workspace.id),
                &auth.user.id,
                "trace.upload",
                &format!("uploaded trace {id} ({format_str}, {frame_count} frames)"),
                now,
            );
            (
                StatusCode::CREATED,
                Json(json!({
                    "id": id,
                    "project_id": project_id,
                    "schema_id": req.schema_id,
                    "share_token": share_token,
                    "share_url": format!("/share/{share_token}"),
                    "filename": filename,
                    "format": format_str,
                    "frame_count": frame_count,
                    "duration_ns": duration_ns,
                    "stats": stats_val,
                    "created_at": now
                })),
            )
                .into_response()
        }
        Err(FbError::NotFound(m)) => api_err(StatusCode::NOT_FOUND, "not_found", m),
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    }
}

/// `GET /api/v1/traces/{id}`
pub async fn get_trace(
    State(state): State<Arc<HubState>>,
    auth: AuthContext,
    Path(id): Path<String>,
) -> Response {
    match state.db.get_trace(&id, &auth.workspace.id) {
        Ok(Some(rec)) => {
            let stats: Value = serde_json::from_str(&rec.stats_json).unwrap_or(json!({}));
            (
                StatusCode::OK,
                Json(json!({
                    "id": rec.id,
                    "project_id": rec.project_id,
                    "workspace_id": rec.workspace_id,
                    "schema_id": rec.schema_id,
                    "share_token": rec.share_token,
                    "share_url": format!("/share/{}", rec.share_token),
                    "filename": rec.filename,
                    "format": rec.format,
                    "frame_count": rec.frame_count,
                    "duration_ns": rec.duration_ns,
                    "stats": stats,
                    "created_at": rec.created_at
                })),
            )
                .into_response()
        }
        Ok(None) => api_err(StatusCode::NOT_FOUND, "not_found", "Trace not found."),
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    }
}

/// `GET /api/v1/share/{token}` — Public read-only JSON permalink strictly scoped to one trace.
pub async fn get_share_json(
    State(state): State<Arc<HubState>>,
    Path(token): Path<String>,
) -> Response {
    let rec = match state.db.get_trace_by_share_token(&token) {
        Ok(Some(t)) => t,
        Ok(None) => return api_err(StatusCode::NOT_FOUND, "not_found", "Share token not found."),
        Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
    };

    let stats: Value = serde_json::from_str(&rec.stats_json).unwrap_or(json!({}));
    let runs = state
        .db
        .list_trace_assertion_runs(&rec.id)
        .unwrap_or_default();

    (
        StatusCode::OK,
        Json(json!({
            "share_token": rec.share_token,
            "filename": rec.filename,
            "format": rec.format,
            "frame_count": rec.frame_count,
            "duration_ns": rec.duration_ns,
            "stats": stats,
            "assertion_runs": runs,
            "created_at": rec.created_at
        })),
    )
        .into_response()
}

/// `GET /share/{token}` — Public dark-chassis Fieldbench HTML share permalink (strictly XSS-escaped).
pub async fn get_share_html(
    State(state): State<Arc<HubState>>,
    Path(token): Path<String>,
) -> Response {
    let rec = match state.db.get_trace_by_share_token(&token) {
        Ok(Some(t)) => t,
        Ok(None) => {
            let body = r#"<section class="card"><h1>Share Link Not Found</h1><p class="muted">No trace matches this share token.</p><p><a class="btn" href="/">Open Fieldbench Workbench</a></p></section>"#;
            return (
                StatusCode::NOT_FOUND,
                Html(render_chassis_page("Not Found", "", body)),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html(render_chassis_page(
                    "Error",
                    "",
                    "<section class=\"card\"><h1>Internal Error</h1></section>",
                )),
            )
                .into_response();
        }
    };

    let stats: Value = serde_json::from_str(&rec.stats_json).unwrap_or(json!({}));
    let avg_load = stats
        .get("bus_stats")
        .and_then(|b| b.get("avg_bus_load_pct"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let id_count = stats.get("id_count").and_then(Value::as_u64).unwrap_or(0);
    let dur_s = (rec.duration_ns as f64) / 1_000_000_000.0;

    let runs = state
        .db
        .list_trace_assertion_runs(&rec.id)
        .unwrap_or_default();

    let mut runs_html = String::new();
    if runs.is_empty() {
        runs_html.push_str(
            r#"<p class="muted">No STL assertion suites executed against this trace yet.</p>"#,
        );
    } else {
        runs_html.push_str(
            "<table><thead><tr><th>Suite</th><th>Status</th><th>Passed</th><th>Failed</th><th>Inconclusive</th></tr></thead><tbody>",
        );
        for run in &runs {
            let badge = if run.failed == 0 && run.inconclusive == 0 && run.passed > 0 {
                r#"<span class="badge badge-pass">PASS</span>"#
            } else if run.failed > 0 {
                r#"<span class="badge badge-fail">FAIL</span>"#
            } else {
                r#"<span class="badge badge-amber">INCONCLUSIVE</span>"#
            };
            runs_html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                escape_html(&run.suite_name),
                badge,
                run.passed,
                run.failed,
                run.inconclusive
            ));
        }
        runs_html.push_str("</tbody></table>");
    }

    let safe_filename = escape_html(&rec.filename);
    let safe_format = escape_html(&rec.format.to_ascii_uppercase());
    let safe_token = escape_html(&rec.share_token);

    let body = format!(
        r#"<section class="card">
  <h1>{safe_filename}</h1>
  <div class="meta-bar mono">
    <span>FORMAT: {safe_format}</span>
    <span>FRAMES: {frames}</span>
    <span>DURATION: {dur_s:.3} s</span>
    <span>UNIQUE IDS: {id_count}</span>
    <span>AVG LOAD: {avg_load:.2}%</span>
  </div>
  <p class="muted mono">Read-only trace permalink · token {safe_token}</p>
  <h2>STL Assertion Runs</h2>
  {runs_html}
  <p style="margin-top:24px"><a class="btn" href="/">Open in Fieldbench Workbench</a></p>
</section>"#,
        frames = rec.frame_count,
    );

    (
        StatusCode::OK,
        Html(render_chassis_page(
            &format!("Trace · {}", rec.filename),
            "",
            &body,
        )),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct RunAssertRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub schema_id: Option<String>,
    #[serde(default)]
    pub dbs_text: Option<String>,
    #[serde(default)]
    pub trace_b64: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    pub fbt_source: String,
    #[serde(default)]
    pub dt_ms: Option<f64>,
}

/// `POST /api/v1/assert/run`
pub async fn run_assert(
    State(state): State<Arc<HubState>>,
    OptionalAuth(maybe_auth): OptionalAuth,
    Json(req): Json<RunAssertRequest>,
) -> Response {
    let references_tenant_data =
        req.project_id.is_some() || req.trace_id.is_some() || req.schema_id.is_some();

    if references_tenant_data && maybe_auth.is_none() {
        return api_err(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Authentication required when referencing project_id, schema_id, or trace_id.",
        );
    }

    if let (Some(pid), Some(auth)) = (req.project_id.as_deref(), maybe_auth.as_ref()) {
        match state.db.get_project(pid, &auth.workspace.id) {
            Ok(Some(_)) => {}
            Ok(None) => return api_err(StatusCode::NOT_FOUND, "not_found", "Project not found."),
            Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
        }
    }

    // 1. Resolve trace (stored or inline)
    let mut attached_schema_id: Option<String> = None;
    let trace: TraceLog = if let Some(tid) = req.trace_id.as_deref() {
        let auth = maybe_auth.as_ref().expect("checked above");
        let rec = match state.db.get_trace(tid, &auth.workspace.id) {
            Ok(Some(t)) => t,
            Ok(None) => return api_err(StatusCode::NOT_FOUND, "not_found", "Trace not found."),
            Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
        };
        attached_schema_id = rec.schema_id.clone();
        match fb_codec::logs::detect_and_read_log(Some(&rec.filename), &rec.payload_blob) {
            Ok(t) => t,
            Err(e) => return api_err(StatusCode::BAD_REQUEST, "trace_parse_error", e.to_string()),
        }
    } else if let Some(b64) = req.trace_b64.as_deref() {
        let bytes = match security::decode_base64(b64) {
            Ok(b) => b,
            Err(e) => return api_err(StatusCode::BAD_REQUEST, "invalid_base64", e),
        };
        match fb_codec::logs::detect_and_read_log(req.filename.as_deref(), &bytes) {
            Ok(t) => t,
            Err(e) => return api_err(StatusCode::BAD_REQUEST, "trace_parse_error", e.to_string()),
        }
    } else {
        return api_err(
            StatusCode::BAD_REQUEST,
            "missing_trace",
            "Provide either trace_id or trace_b64.",
        );
    };

    // 2. Resolve schema (explicit schema_id -> inline dbs_text -> trace's attached schema -> empty DB)
    let bus_db: BusDatabase = if let Some(sid) = req.schema_id.as_deref() {
        let auth = maybe_auth.as_ref().expect("checked above");
        let rec = match state.db.get_schema(sid, &auth.workspace.id) {
            Ok(Some(s)) => s,
            Ok(None) => return api_err(StatusCode::NOT_FOUND, "not_found", "Schema not found."),
            Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
        };
        match fb_schema::parse_auto(&rec.filename, &rec.content) {
            Ok(db) => db,
            Err(e) => return api_err(StatusCode::BAD_REQUEST, "schema_parse_error", e.to_string()),
        }
    } else if let Some(text) = req.dbs_text.as_deref() {
        match fb_schema::parse_auto("inline.dbc", text) {
            Ok(db) => db,
            Err(e) => return api_err(StatusCode::BAD_REQUEST, "schema_parse_error", e.to_string()),
        }
    } else if let (Some(sid), Some(auth)) = (attached_schema_id.as_deref(), maybe_auth.as_ref()) {
        match state.db.get_schema(sid, &auth.workspace.id) {
            Ok(Some(rec)) => fb_schema::parse_auto(&rec.filename, &rec.content).unwrap_or_default(),
            _ => BusDatabase::default(),
        }
    } else {
        BusDatabase::default()
    };

    // 3. Parse suite and evaluate
    let suite = match fb_assert::parse_suite(&req.fbt_source) {
        Ok(s) => s,
        Err(e) => return api_err(StatusCode::BAD_REQUEST, "fbt_parse_error", e.to_string()),
    };

    let mut opts = EvalOptions {
        nominal_bitrate: bus_db.nominal_bitrate,
        data_bitrate: bus_db.data_bitrate,
        ..EvalOptions::default()
    };
    if let Some(dt_ms) = req.dt_ms {
        opts = opts.with_dt_ms(dt_ms);
    }

    let report = fb_assert::run_suite(&suite, &bus_db, &trace, &opts);
    let store = SignalStore::from_trace(&bus_db, &trace);
    let mut series_map: BTreeMap<String, SignalSeries> = BTreeMap::new();
    for path in store.signal_paths() {
        if let Some(col) = store.signal(path) {
            series_map.insert(path.to_string(), col.series.clone());
        }
    }

    let junit_xml = fb_assert::to_junit_xml(&report);
    let sarif_json = fb_assert::to_sarif_json(&report);
    let html_report = fb_assert::to_html_report(&report, &series_map);
    let report_json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());

    let mut run_id: Option<String> = None;
    if let (Some(pid), Some(auth)) = (req.project_id.as_deref(), maybe_auth.as_ref()) {
        let id = security::new_id("run");
        let now = security::now_unix_secs();
        match state.db.insert_assertion_run(NewAssertionRunParams {
            id: &id,
            project_id: pid,
            workspace_id: &auth.workspace.id,
            trace_id: req.trace_id.as_deref(),
            suite_name: &report.suite_name,
            fbt_source: &req.fbt_source,
            passed: report.passed as i64,
            failed: report.failed as i64,
            inconclusive: report.inconclusive as i64,
            report_json: &report_json,
            junit_xml: &junit_xml,
            sarif_json: &sarif_json,
            html_report: &html_report,
            created_at: now,
        }) {
            Ok(()) => {
                let _ = state.db.log_audit(
                    Some(&auth.workspace.id),
                    &auth.user.id,
                    "assert.run",
                    &format!(
                        "ran suite '{}' (pass={}, fail={}, inc={})",
                        report.suite_name, report.passed, report.failed, report.inconclusive
                    ),
                    now,
                );
                run_id = Some(id);
            }
            Err(FbError::NotFound(m)) => return api_err(StatusCode::NOT_FOUND, "not_found", m),
            Err(e) => return api_err(StatusCode::INTERNAL_SERVER_ERROR, "db_error", e.to_string()),
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "run_id": run_id,
            "report": report,
            "junit_xml": junit_xml,
            "sarif_json": sarif_json,
            "html_report": html_report
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct SimEv600Request {
    #[serde(default)]
    pub scenario: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub seed: Option<u64>,
}

fn parse_ev600_scenario(s: Option<&str>) -> Result<Ev600Scenario, String> {
    match s
        .unwrap_or("normal_drive_cycle")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "normal" | "normal_drive_cycle" => Ok(Ev600Scenario::NormalDriveCycle),
        "hard_braking" | "hard_braking_regen" => Ok(Ev600Scenario::HardBrakingRegen),
        "thermal" | "thermal_overload" => Ok(Ev600Scenario::ThermalOverload),
        "faulted_bms_crc" | "crc_fault" | "bms_crc" => Ok(Ev600Scenario::FaultedBmsCrc),
        "interactive" => Ok(Ev600Scenario::Interactive),
        other => Err(format!(
            "unknown EV-600 scenario '{other}' (expected normal_drive_cycle, hard_braking_regen, thermal_overload, faulted_bms_crc, interactive)"
        )),
    }
}

fn ev600_twin_stl_suite() -> AssertionSuite {
    AssertionSuite {
        name: "EV-600 Digital Twin Safety".to_string(),
        description: "Temporal safety & bus compliance checks aligned with EV-600 6-ECU twin"
            .to_string(),
        assertions: vec![
            AssertionSpec::new(
                "Pack Thermal Ceiling",
                "always (BMS_PackStatus.PackTemp <= 60.0)",
            )
            .with_unit("degC")
            .with_severity("critical"),
            AssertionSpec::new(
                "HV Pack Voltage Envelope",
                "always (BMS_PackStatus.PackVoltage >= 450.0 and BMS_PackStatus.PackVoltage <= 720.0)",
            )
            .with_unit("V")
            .with_severity("critical"),
            AssertionSpec::new(
                "Pack SoC Operating Window",
                "always (BMS_PackStatus.Soc >= 5.0 and BMS_PackStatus.Soc <= 100.0)",
            )
            .with_unit("%")
            .with_severity("high"),
            AssertionSpec::new(
                "Inverter Motor Speed Limit",
                "always (Inverter_Status.MotorRpm >= -2000.0 and Inverter_Status.MotorRpm <= 16000.0)",
            )
            .with_unit("rpm")
            .with_severity("high"),
            AssertionSpec::new("CAN0 Bus Load Ceiling", "always (bus_load(0) < 70)")
                .with_unit("%")
                .with_severity("high"),
            AssertionSpec::new(
                "Core Powertrain Heartbeats",
                "frame_present(0x100) and frame_present(0x101) and frame_present(0x110)",
            )
            .with_severity("critical"),
        ],
    }
}

/// `POST /api/v1/sim/ev600`
pub async fn sim_ev600(Json(req): Json<SimEv600Request>) -> Response {
    let scenario = match parse_ev600_scenario(req.scenario.as_deref()) {
        Ok(s) => s,
        Err(msg) => return api_err(StatusCode::BAD_REQUEST, "invalid_scenario", msg),
    };

    let duration_ms = req.duration_ms.unwrap_or(2_000).clamp(100, 30_000);
    let mut cfg = SimConfig {
        duration_ms,
        ..SimConfig::default()
    };
    if let Some(seed) = req.seed {
        cfg.seed = seed;
    }

    let run = match run_ev600_simulation(scenario, cfg) {
        Ok(r) => r,
        Err(e) => {
            return api_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "sim_error",
                e.to_string(),
            );
        }
    };

    let db = ev600_database();
    let trace = TraceLog::from_frames("fb-sim-ev600", run.frames.clone());
    let suite = ev600_twin_stl_suite();
    let opts = EvalOptions {
        nominal_bitrate: db.nominal_bitrate,
        data_bitrate: db.data_bitrate,
        ..EvalOptions::default()
    };
    let report = fb_assert::run_suite(&suite, &db, &trace, &opts);

    let frame_count = run.frames.len();
    let sample_frames: Vec<_> = run.frames.into_iter().take(64).collect();

    (
        StatusCode::OK,
        Json(json!({
            "scenario": scenario,
            "summary": run.summary,
            "final_state": run.final_state,
            "frame_count": frame_count,
            "sample_frames": sample_frames,
            "report": report
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct DiagExchangeRequest {
    #[serde(default)]
    pub ecu: Option<String>,
    pub hex_req: String,
    #[serde(default)]
    pub reset: bool,
}

#[derive(Debug, Serialize)]
struct DiagExchangeResponse {
    #[serde(flatten)]
    exchange: DiagExchange,
    ecu: String,
    request_hex: String,
    response_hex: String,
}

/// `POST /api/v1/diag/exchange`
pub async fn diag_exchange(
    State(state): State<Arc<HubState>>,
    Json(req): Json<DiagExchangeRequest>,
) -> Response {
    let ecu_key = req
        .ecu
        .as_deref()
        .unwrap_or("bms")
        .trim()
        .to_ascii_lowercase();

    let is_bms = match ecu_key.as_str() {
        "bms" | "ev600-bms" => true,
        "inverter" | "inv" | "ev600-inv" => false,
        other => {
            return api_err(
                StatusCode::BAD_REQUEST,
                "unknown_ecu",
                format!("Unknown virtual ECU '{other}'. Expected 'bms' or 'inverter'."),
            );
        }
    };

    let pdu = match fb_diag::decode_hex(&req.hex_req) {
        Ok(bytes) if !bytes.is_empty() => bytes,
        Ok(_) => {
            return api_err(
                StatusCode::BAD_REQUEST,
                "empty_request",
                "UDS hex_req must contain at least one byte.",
            );
        }
        Err(e) => return api_err(StatusCode::BAD_REQUEST, "invalid_hex", e.to_string()),
    };

    let mut ecus = state
        .diag_ecus
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let transport = if is_bms {
        if req.reset {
            ecus.bms = fb_diag::IsoTpEcuTransport::classic_can(fb_diag::VirtualEcu::ev600_bms());
        }
        &mut ecus.bms
    } else {
        if req.reset {
            ecus.inverter =
                fb_diag::IsoTpEcuTransport::classic_can(fb_diag::VirtualEcu::ev600_inverter());
        }
        &mut ecus.inverter
    };

    if let Err(e) = transport.send_raw(&pdu) {
        return api_err(
            StatusCode::BAD_REQUEST,
            "diag_transport_error",
            e.to_string(),
        );
    }

    let Some(exchange) = transport.exchanges().last().cloned() else {
        return api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "diag_error",
            "No diagnostic exchange recorded.",
        );
    };

    let request_hex = fb_diag::encode_hex(&exchange.request);
    let response_hex = fb_diag::encode_hex(&exchange.response);
    let ecu_name = transport.ecu.db.ecu_name.clone();

    (
        StatusCode::OK,
        Json(DiagExchangeResponse {
            exchange,
            ecu: ecu_name,
            request_hex,
            response_hex,
        }),
    )
        .into_response()
}
