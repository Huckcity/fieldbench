//! Authentication, session management, and tenant-bound request extractors.
//!
//! - Passwords are stretched with 10,000 rounds of salted SHA-256 and verified in constant time.
//! - Session tokens are 32 random bytes (hex-encoded); only their SHA-256 hash is stored in SQLite.
//! - Sessions are accepted via `Authorization: Bearer <token>` or `Cookie: fb_session=<token>`.

use crate::HubState;
use crate::db::{UserRecord, WorkspaceRecord};
use crate::security;
use axum::Json;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use fb_core::FbError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

pub const SESSION_COOKIE_NAME: &str = "fb_session";
pub const SESSION_TTL_SECS: i64 = 30 * 86_400;

/// Authenticated request principal bound to a single tenant (`workspace`).
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user: UserRecord,
    pub workspace: WorkspaceRecord,
    pub token_hash: String,
}

/// Optional authentication extractor.
///
/// - No credentials supplied -> `Ok(OptionalAuth(None))`
/// - Valid credentials supplied -> `Ok(OptionalAuth(Some(ctx)))`
/// - Invalid/tampered/expired credentials supplied -> `Err(401 Unauthorized)`
#[derive(Debug, Clone)]
pub struct OptionalAuth(pub Option<AuthContext>);

/// Extract a raw bearer or session-cookie token from HTTP headers.
pub fn extract_raw_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth_val.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            let tok = rest.trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        } else if !trimmed.is_empty() {
            // Non-empty malformed Authorization header -> force failure rather than silent fallback
            return Some(trimmed.to_string());
        }
    }

    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix("fb_session=") {
                let tok = val.trim();
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }

    None
}

fn unauthorized_response(message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "unauthorized",
            "message": message
        })),
    )
        .into_response()
}

impl FromRequestParts<Arc<HubState>> for AuthContext {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<HubState>,
    ) -> Result<Self, Self::Rejection> {
        let Some(raw_token) = extract_raw_token(&parts.headers) else {
            return Err(unauthorized_response(
                "Authentication required. Supply Authorization: Bearer <token> or fb_session cookie.",
            ));
        };

        let token_hash = security::sha256_hex(raw_token.as_bytes());
        let now = security::now_unix_secs();
        match state.db.lookup_session(&token_hash, now) {
            Ok(Some((user, workspace))) => Ok(AuthContext {
                user,
                workspace,
                token_hash,
            }),
            Ok(None) => Err(unauthorized_response("Invalid or expired session token.")),
            Err(_) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "internal_error",
                    "message": "Session verification failed."
                })),
            )
                .into_response()),
        }
    }
}

impl FromRequestParts<Arc<HubState>> for OptionalAuth {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<HubState>,
    ) -> Result<Self, Self::Rejection> {
        let Some(raw_token) = extract_raw_token(&parts.headers) else {
            return Ok(OptionalAuth(None));
        };

        let token_hash = security::sha256_hex(raw_token.as_bytes());
        let now = security::now_unix_secs();
        match state.db.lookup_session(&token_hash, now) {
            Ok(Some((user, workspace))) => Ok(OptionalAuth(Some(AuthContext {
                user,
                workspace,
                token_hash,
            }))),
            Ok(None) => Err(unauthorized_response("Invalid or expired session token.")),
            Err(_) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "internal_error",
                    "message": "Session verification failed."
                })),
            )
                .into_response()),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub workspace_name: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct AuthResponse {
    pub token: String,
    pub user: UserRecord,
    pub workspace: WorkspaceRecord,
}

fn normalize_email(raw: &str) -> Result<String, &'static str> {
    let email = raw.trim().to_ascii_lowercase();
    if email.len() < 3 || email.len() > 254 {
        return Err("Valid email address is required.");
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err("Email address must contain '@'.");
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err("Email address is malformed.");
    }
    Ok(email)
}

fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        format!("ws-{}", security::random_hex(4))
    } else {
        format!("{trimmed}-{}", security::random_hex(4))
    }
}

fn build_session_cookie(token: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}"
    ))
    .expect("hex token is always valid header value")
}

fn build_clear_cookie() -> HeaderValue {
    HeaderValue::from_static("fb_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

/// `POST /api/v1/auth/register`
pub async fn register(
    State(state): State<Arc<HubState>>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let email = match normalize_email(&req.email) {
        Ok(e) => e,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_email", "message": msg })),
            )
                .into_response();
        }
    };

    if req.password.len() < 6 || req.password.len() > 1024 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_password",
                "message": "Password must be between 6 and 1024 characters."
            })),
        )
            .into_response();
    }

    let ws_name = {
        let trimmed = req.workspace_name.trim();
        if trimmed.is_empty() {
            email
                .split('@')
                .next()
                .unwrap_or("Fieldbench Team")
                .to_string()
        } else {
            trimmed.chars().take(128).collect()
        }
    };

    let ws_id = security::new_id("ws");
    let ws_slug = slugify(&ws_name);
    let user_id = security::new_id("usr");
    let salt = security::generate_password_salt();
    let password_hash = security::hash_password(&req.password, &salt);
    let now = security::now_unix_secs();

    let tier = state
        .db
        .highest_active_tier_for_email(&email)
        .ok()
        .flatten()
        .unwrap_or_else(|| "free".to_string());

    let (workspace, user) = match state.db.create_workspace_and_user(
        &ws_id,
        &ws_name,
        &ws_slug,
        &tier,
        &user_id,
        &email,
        &password_hash,
        &salt,
        now,
    ) {
        Ok(pair) => pair,
        Err(FbError::Validation(code)) if code == "email_taken" => {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "email_taken",
                    "message": "An account with this email already exists."
                })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db_error", "message": e.to_string() })),
            )
                .into_response();
        }
    };

    let raw_token = security::random_hex(32);
    let token_hash = security::sha256_hex(raw_token.as_bytes());
    let expires_at = now + SESSION_TTL_SECS;

    if let Err(e) = state
        .db
        .create_session(&token_hash, &user.id, &workspace.id, expires_at, now)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "session_error", "message": e.to_string() })),
        )
            .into_response();
    }

    let _ = state.db.log_audit(
        Some(&workspace.id),
        &user.id,
        "auth.register",
        &format!("registered workspace {} ({})", workspace.id, tier),
        now,
    );

    let mut resp = (
        StatusCode::CREATED,
        Json(AuthResponse {
            token: raw_token.clone(),
            user,
            workspace,
        }),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie(&raw_token));
    resp
}

/// `POST /api/v1/auth/login`
pub async fn login(State(state): State<Arc<HubState>>, Json(req): Json<LoginRequest>) -> Response {
    let email = req.email.trim().to_ascii_lowercase();
    let row = match state.db.find_user_by_email(&email) {
        Ok(Some(r)) => r,
        Ok(None) => {
            // Perform equivalent work to avoid timing-based email enumeration
            let _ = security::hash_password(&req.password, "00000000000000000000000000000000");
            return unauthorized_response("Invalid email or password.");
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db_error", "message": e.to_string() })),
            )
                .into_response();
        }
    };

    if !security::verify_password(&req.password, &row.password_salt, &row.password_hash) {
        return unauthorized_response("Invalid email or password.");
    }

    let workspace = match state.db.get_workspace(&row.user.workspace_id) {
        Ok(Some(ws)) => ws,
        Ok(None) => return unauthorized_response("Workspace not found."),
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db_error", "message": e.to_string() })),
            )
                .into_response();
        }
    };

    let now = security::now_unix_secs();
    let raw_token = security::random_hex(32);
    let token_hash = security::sha256_hex(raw_token.as_bytes());
    let expires_at = now + SESSION_TTL_SECS;

    if let Err(e) =
        state
            .db
            .create_session(&token_hash, &row.user.id, &workspace.id, expires_at, now)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "session_error", "message": e.to_string() })),
        )
            .into_response();
    }

    let _ = state.db.log_audit(
        Some(&workspace.id),
        &row.user.id,
        "auth.login",
        "session issued",
        now,
    );

    let mut resp = (
        StatusCode::OK,
        Json(AuthResponse {
            token: raw_token.clone(),
            user: row.user,
            workspace,
        }),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_session_cookie(&raw_token));
    resp
}

/// `POST /api/v1/auth/logout`
pub async fn logout(State(state): State<Arc<HubState>>, headers: HeaderMap) -> Response {
    if let Some(raw_token) = extract_raw_token(&headers) {
        let token_hash = security::sha256_hex(raw_token.as_bytes());
        let now = security::now_unix_secs();
        if let Ok(Some((user, ws))) = state.db.lookup_session(&token_hash, now) {
            let _ = state.db.log_audit(
                Some(&ws.id),
                &user.id,
                "auth.logout",
                "session revoked",
                now,
            );
        }
        let _ = state.db.delete_session(&token_hash);
    }

    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, build_clear_cookie());
    resp
}

/// `GET /api/v1/auth/me`
pub async fn me(auth: AuthContext) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "user": auth.user,
            "workspace": auth.workspace
        })),
    )
        .into_response()
}
