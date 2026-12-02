//! Multi-tenant SQLite storage layer (`rusqlite` bundled, WAL mode, foreign keys ON,
//! 100% parameterized queries, and strict `workspace_id` isolation).

use fb_core::{FbError, FbResult};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    tier TEXT NOT NULL DEFAULT 'free',
    active INTEGER NOT NULL DEFAULT 1,
    stripe_customer_id TEXT,
    stripe_subscription_id TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS schemas (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    format TEXT NOT NULL,
    content TEXT NOT NULL,
    msg_count INTEGER NOT NULL,
    sig_count INTEGER NOT NULL,
    lint_errors INTEGER NOT NULL,
    lint_json TEXT NOT NULL,
    sched_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS traces (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    schema_id TEXT REFERENCES schemas(id) ON DELETE SET NULL,
    share_token TEXT NOT NULL UNIQUE,
    filename TEXT NOT NULL,
    format TEXT NOT NULL,
    frame_count INTEGER NOT NULL,
    duration_ns INTEGER NOT NULL,
    payload_blob BLOB NOT NULL,
    stats_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS assertion_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    trace_id TEXT REFERENCES traces(id) ON DELETE SET NULL,
    suite_name TEXT NOT NULL,
    fbt_source TEXT NOT NULL,
    passed INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    inconclusive INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    junit_xml TEXT NOT NULL,
    sarif_json TEXT NOT NULL,
    html_report TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS licenses (
    id TEXT PRIMARY KEY,
    key_hash TEXT NOT NULL UNIQUE,
    tier TEXT NOT NULL,
    email TEXT NOT NULL,
    seats INTEGER NOT NULL,
    stripe_session_id TEXT UNIQUE,
    stripe_customer_id TEXT,
    stripe_subscription_id TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    issued_at INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS stripe_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    payload_summary TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_workspace ON users(workspace_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_projects_workspace ON projects(workspace_id);
CREATE INDEX IF NOT EXISTS idx_schemas_project_ws ON schemas(project_id, workspace_id);
CREATE INDEX IF NOT EXISTS idx_traces_project_ws ON traces(project_id, workspace_id);
CREATE INDEX IF NOT EXISTS idx_traces_share_token ON traces(share_token);
CREATE INDEX IF NOT EXISTS idx_runs_project_ws ON assertion_runs(project_id, workspace_id);
CREATE INDEX IF NOT EXISTS idx_runs_trace ON assertion_runs(trace_id);
CREATE INDEX IF NOT EXISTS idx_licenses_email ON licenses(email);
CREATE INDEX IF NOT EXISTS idx_licenses_sub ON licenses(stripe_subscription_id);
CREATE INDEX IF NOT EXISTS idx_licenses_cust ON licenses(stripe_customer_id);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRecord {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub tier: String,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_customer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_subscription_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: String,
    pub workspace_id: String,
    pub email: String,
    pub role: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct UserAuthRow {
    pub user: UserRecord,
    pub password_hash: String,
    pub password_salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRecord {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    pub description: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaRecord {
    pub id: String,
    pub project_id: String,
    pub workspace_id: String,
    pub filename: String,
    pub format: String,
    pub content: String,
    pub msg_count: i64,
    pub sig_count: i64,
    pub lint_errors: i64,
    pub lint_json: String,
    pub sched_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaSummary {
    pub id: String,
    pub project_id: String,
    pub filename: String,
    pub format: String,
    pub msg_count: i64,
    pub sig_count: i64,
    pub lint_errors: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct TraceRecord {
    pub id: String,
    pub project_id: String,
    pub workspace_id: String,
    pub schema_id: Option<String>,
    pub share_token: String,
    pub filename: String,
    pub format: String,
    pub frame_count: i64,
    pub duration_ns: i64,
    pub payload_blob: Vec<u8>,
    pub stats_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSummary {
    pub id: String,
    pub project_id: String,
    pub schema_id: Option<String>,
    pub share_token: String,
    pub share_url: String,
    pub filename: String,
    pub format: String,
    pub frame_count: i64,
    pub duration_ns: i64,
    pub stats_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssertionRunRecord {
    pub id: String,
    pub project_id: String,
    pub workspace_id: String,
    pub trace_id: Option<String>,
    pub suite_name: String,
    pub fbt_source: String,
    pub passed: i64,
    pub failed: i64,
    pub inconclusive: i64,
    pub report_json: String,
    pub junit_xml: String,
    pub sarif_json: String,
    pub html_report: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssertionRunSummary {
    pub id: String,
    pub trace_id: Option<String>,
    pub suite_name: String,
    pub passed: i64,
    pub failed: i64,
    pub inconclusive: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseRecord {
    pub id: String,
    #[serde(skip_serializing)]
    pub key_hash: String,
    pub tier: String,
    pub email: String,
    pub seats: i64,
    pub stripe_session_id: Option<String>,
    pub stripe_customer_id: Option<String>,
    pub stripe_subscription_id: Option<String>,
    pub active: bool,
    pub issued_at: i64,
    pub revoked_at: Option<i64>,
}

/// New trace payload parameters for [`Db::insert_trace`].
pub struct NewTraceParams<'a> {
    pub id: &'a str,
    pub project_id: &'a str,
    pub workspace_id: &'a str,
    pub schema_id: Option<&'a str>,
    pub share_token: &'a str,
    pub filename: &'a str,
    pub format: &'a str,
    pub frame_count: i64,
    pub duration_ns: i64,
    pub payload_blob: &'a [u8],
    pub stats_json: &'a str,
    pub created_at: i64,
}

/// New schema payload parameters for [`Db::insert_schema`].
pub struct NewSchemaParams<'a> {
    pub id: &'a str,
    pub project_id: &'a str,
    pub workspace_id: &'a str,
    pub filename: &'a str,
    pub format: &'a str,
    pub content: &'a str,
    pub msg_count: i64,
    pub sig_count: i64,
    pub lint_errors: i64,
    pub lint_json: &'a str,
    pub sched_json: &'a str,
    pub created_at: i64,
}

/// New assertion run parameters for [`Db::insert_assertion_run`].
pub struct NewAssertionRunParams<'a> {
    pub id: &'a str,
    pub project_id: &'a str,
    pub workspace_id: &'a str,
    pub trace_id: Option<&'a str>,
    pub suite_name: &'a str,
    pub fbt_source: &'a str,
    pub passed: i64,
    pub failed: i64,
    pub inconclusive: i64,
    pub report_json: &'a str,
    pub junit_xml: &'a str,
    pub sarif_json: &'a str,
    pub html_report: &'a str,
    pub created_at: i64,
}

/// New license parameters for [`Db::insert_license`].
pub struct NewLicenseParams<'a> {
    pub id: &'a str,
    pub key_hash: &'a str,
    pub tier: &'a str,
    pub email: &'a str,
    pub seats: i64,
    pub stripe_session_id: Option<&'a str>,
    pub stripe_customer_id: Option<&'a str>,
    pub stripe_subscription_id: Option<&'a str>,
    pub issued_at: i64,
}

/// Cloneable thread-safe SQLite database handle.
#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

impl Db {
    /// Open (or create) the SQLite database at `path` (supports `":memory:"`).
    pub fn open(path: &Path) -> FbResult<Self> {
        let conn = if path.as_os_str() == ":memory:" {
            Connection::open_in_memory()
                .map_err(|e| FbError::Transport(format!("failed to open in-memory sqlite: {e}")))?
        } else {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            Connection::open(path).map_err(|e| {
                FbError::Transport(format!("failed to open sqlite '{}': {e}", path.display()))
            })?
        };

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| FbError::Transport(format!("failed to configure sqlite pragmas: {e}")))?;

        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| FbError::Transport(format!("failed to initialize sqlite schema: {e}")))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Append an audit trail record (never pass secrets, raw keys, or raw tokens).
    pub fn log_audit(
        &self,
        workspace_id: Option<&str>,
        actor: &str,
        action: &str,
        detail: &str,
        created_at: i64,
    ) -> FbResult<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO audit_log (workspace_id, actor, action, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![workspace_id, actor, action, detail, created_at],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Create a workspace + initial admin user atomically inside a transaction.
    ///
    /// Returns `Err(FbError::Validation("email_taken"))` if the email already exists.
    #[allow(clippy::too_many_arguments)]
    pub fn create_workspace_and_user(
        &self,
        workspace_id: &str,
        workspace_name: &str,
        workspace_slug: &str,
        tier: &str,
        user_id: &str,
        email: &str,
        password_hash: &str,
        password_salt: &str,
        created_at: i64,
    ) -> FbResult<(WorkspaceRecord, UserRecord)> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db_err)?;

        let existing: Option<String> = tx
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![email],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if existing.is_some() {
            return Err(FbError::Validation("email_taken".to_string()));
        }

        tx.execute(
            "INSERT INTO workspaces (id, name, slug, tier, active, stripe_customer_id, stripe_subscription_id, created_at)
             VALUES (?1, ?2, ?3, ?4, 1, NULL, NULL, ?5)",
            params![workspace_id, workspace_name, workspace_slug, tier, created_at],
        )
        .map_err(db_err)?;

        tx.execute(
            "INSERT INTO users (id, workspace_id, email, password_hash, password_salt, role, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'admin', ?6)",
            params![user_id, workspace_id, email, password_hash, password_salt, created_at],
        )
        .map_err(db_err)?;

        tx.commit().map_err(db_err)?;

        Ok((
            WorkspaceRecord {
                id: workspace_id.to_string(),
                name: workspace_name.to_string(),
                slug: workspace_slug.to_string(),
                tier: tier.to_string(),
                active: true,
                stripe_customer_id: None,
                stripe_subscription_id: None,
                created_at,
            },
            UserRecord {
                id: user_id.to_string(),
                workspace_id: workspace_id.to_string(),
                email: email.to_string(),
                role: "admin".to_string(),
                created_at,
            },
        ))
    }

    pub fn find_user_by_email(&self, email: &str) -> FbResult<Option<UserAuthRow>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, workspace_id, email, password_hash, password_salt, role, created_at
             FROM users WHERE email = ?1",
            params![email],
            |row| {
                Ok(UserAuthRow {
                    user: UserRecord {
                        id: row.get(0)?,
                        workspace_id: row.get(1)?,
                        email: row.get(2)?,
                        role: row.get(5)?,
                        created_at: row.get(6)?,
                    },
                    password_hash: row.get(3)?,
                    password_salt: row.get(4)?,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    pub fn get_workspace(&self, workspace_id: &str) -> FbResult<Option<WorkspaceRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, name, slug, tier, active, stripe_customer_id, stripe_subscription_id, created_at
             FROM workspaces WHERE id = ?1",
            params![workspace_id],
            row_to_workspace,
        )
        .optional()
        .map_err(db_err)
    }

    pub fn create_session(
        &self,
        token_hash: &str,
        user_id: &str,
        workspace_id: &str,
        expires_at: i64,
        created_at: i64,
    ) -> FbResult<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, workspace_id, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![token_hash, user_id, workspace_id, expires_at, created_at],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn delete_session(&self, token_hash: &str) -> FbResult<()> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![token_hash],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn lookup_session(
        &self,
        token_hash: &str,
        now_epoch_s: i64,
    ) -> FbResult<Option<(UserRecord, WorkspaceRecord)>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT u.id, u.workspace_id, u.email, u.role, u.created_at,
                    w.id, w.name, w.slug, w.tier, w.active, w.stripe_customer_id, w.stripe_subscription_id, w.created_at
             FROM sessions s
             JOIN users u ON u.id = s.user_id AND u.workspace_id = s.workspace_id
             JOIN workspaces w ON w.id = s.workspace_id
             WHERE s.token_hash = ?1 AND s.expires_at > ?2",
            params![token_hash, now_epoch_s],
            |row| {
                let user = UserRecord {
                    id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    email: row.get(2)?,
                    role: row.get(3)?,
                    created_at: row.get(4)?,
                };
                let ws = WorkspaceRecord {
                    id: row.get(5)?,
                    name: row.get(6)?,
                    slug: row.get(7)?,
                    tier: row.get(8)?,
                    active: row.get::<_, i64>(9)? != 0,
                    stripe_customer_id: row.get(10)?,
                    stripe_subscription_id: row.get(11)?,
                    created_at: row.get(12)?,
                };
                Ok((user, ws))
            },
        )
        .optional()
        .map_err(db_err)
    }

    pub fn create_project(
        &self,
        id: &str,
        workspace_id: &str,
        name: &str,
        description: &str,
        created_at: i64,
    ) -> FbResult<ProjectRecord> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO projects (id, workspace_id, name, description, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, workspace_id, name, description, created_at],
        )
        .map_err(db_err)?;
        Ok(ProjectRecord {
            id: id.to_string(),
            workspace_id: workspace_id.to_string(),
            name: name.to_string(),
            description: description.to_string(),
            created_at,
        })
    }

    pub fn list_projects(&self, workspace_id: &str) -> FbResult<Vec<ProjectRecord>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, workspace_id, name, description, created_at
                 FROM projects WHERE workspace_id = ?1 ORDER BY created_at DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![workspace_id], |row| {
                Ok(ProjectRecord {
                    id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    name: row.get(2)?,
                    description: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn get_project(&self, id: &str, workspace_id: &str) -> FbResult<Option<ProjectRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, workspace_id, name, description, created_at
             FROM projects WHERE id = ?1 AND workspace_id = ?2",
            params![id, workspace_id],
            |row| {
                Ok(ProjectRecord {
                    id: row.get(0)?,
                    workspace_id: row.get(1)?,
                    name: row.get(2)?,
                    description: row.get(3)?,
                    created_at: row.get(4)?,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    pub fn insert_schema(&self, p: NewSchemaParams<'_>) -> FbResult<()> {
        let conn = self.lock();
        let project_ok: Option<String> = conn
            .query_row(
                "SELECT id FROM projects WHERE id = ?1 AND workspace_id = ?2",
                params![p.project_id, p.workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if project_ok.is_none() {
            return Err(FbError::NotFound("project not found".to_string()));
        }

        conn.execute(
            "INSERT INTO schemas (id, project_id, workspace_id, filename, format, content, msg_count, sig_count, lint_errors, lint_json, sched_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                p.id,
                p.project_id,
                p.workspace_id,
                p.filename,
                p.format,
                p.content,
                p.msg_count,
                p.sig_count,
                p.lint_errors,
                p.lint_json,
                p.sched_json,
                p.created_at
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn list_project_schemas(
        &self,
        project_id: &str,
        workspace_id: &str,
    ) -> FbResult<Vec<SchemaSummary>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, filename, format, msg_count, sig_count, lint_errors, created_at
                 FROM schemas WHERE project_id = ?1 AND workspace_id = ?2 ORDER BY created_at DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![project_id, workspace_id], |row| {
                Ok(SchemaSummary {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    filename: row.get(2)?,
                    format: row.get(3)?,
                    msg_count: row.get(4)?,
                    sig_count: row.get(5)?,
                    lint_errors: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn get_schema(&self, id: &str, workspace_id: &str) -> FbResult<Option<SchemaRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, project_id, workspace_id, filename, format, content, msg_count, sig_count, lint_errors, lint_json, sched_json, created_at
             FROM schemas WHERE id = ?1 AND workspace_id = ?2",
            params![id, workspace_id],
            |row| {
                Ok(SchemaRecord {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    workspace_id: row.get(2)?,
                    filename: row.get(3)?,
                    format: row.get(4)?,
                    content: row.get(5)?,
                    msg_count: row.get(6)?,
                    sig_count: row.get(7)?,
                    lint_errors: row.get(8)?,
                    lint_json: row.get(9)?,
                    sched_json: row.get(10)?,
                    created_at: row.get(11)?,
                })
            },
        )
        .optional()
        .map_err(db_err)
    }

    pub fn insert_trace(&self, p: NewTraceParams<'_>) -> FbResult<()> {
        let conn = self.lock();
        let project_ok: Option<String> = conn
            .query_row(
                "SELECT id FROM projects WHERE id = ?1 AND workspace_id = ?2",
                params![p.project_id, p.workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if project_ok.is_none() {
            return Err(FbError::NotFound("project not found".to_string()));
        }

        if let Some(sid) = p.schema_id {
            let schema_ok: Option<String> = conn
                .query_row(
                    "SELECT id FROM schemas WHERE id = ?1 AND workspace_id = ?2",
                    params![sid, p.workspace_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if schema_ok.is_none() {
                return Err(FbError::NotFound("schema not found".to_string()));
            }
        }

        conn.execute(
            "INSERT INTO traces (id, project_id, workspace_id, schema_id, share_token, filename, format, frame_count, duration_ns, payload_blob, stats_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                p.id,
                p.project_id,
                p.workspace_id,
                p.schema_id,
                p.share_token,
                p.filename,
                p.format,
                p.frame_count,
                p.duration_ns,
                p.payload_blob,
                p.stats_json,
                p.created_at
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn list_project_traces(
        &self,
        project_id: &str,
        workspace_id: &str,
    ) -> FbResult<Vec<TraceSummary>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, schema_id, share_token, filename, format, frame_count, duration_ns, stats_json, created_at
                 FROM traces WHERE project_id = ?1 AND workspace_id = ?2 ORDER BY created_at DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![project_id, workspace_id], |row| {
                let share_token: String = row.get(3)?;
                Ok(TraceSummary {
                    id: row.get(0)?,
                    project_id: row.get(1)?,
                    schema_id: row.get(2)?,
                    share_url: format!("/share/{share_token}"),
                    share_token,
                    filename: row.get(4)?,
                    format: row.get(5)?,
                    frame_count: row.get(6)?,
                    duration_ns: row.get(7)?,
                    stats_json: row.get(8)?,
                    created_at: row.get(9)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn get_trace(&self, id: &str, workspace_id: &str) -> FbResult<Option<TraceRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, project_id, workspace_id, schema_id, share_token, filename, format, frame_count, duration_ns, payload_blob, stats_json, created_at
             FROM traces WHERE id = ?1 AND workspace_id = ?2",
            params![id, workspace_id],
            row_to_trace,
        )
        .optional()
        .map_err(db_err)
    }

    /// Public read-only share lookup strictly scoped to the single pinned trace token.
    pub fn get_trace_by_share_token(&self, token: &str) -> FbResult<Option<TraceRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, project_id, workspace_id, schema_id, share_token, filename, format, frame_count, duration_ns, payload_blob, stats_json, created_at
             FROM traces WHERE share_token = ?1",
            params![token],
            row_to_trace,
        )
        .optional()
        .map_err(db_err)
    }

    pub fn insert_assertion_run(&self, p: NewAssertionRunParams<'_>) -> FbResult<()> {
        let conn = self.lock();
        let project_ok: Option<String> = conn
            .query_row(
                "SELECT id FROM projects WHERE id = ?1 AND workspace_id = ?2",
                params![p.project_id, p.workspace_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if project_ok.is_none() {
            return Err(FbError::NotFound("project not found".to_string()));
        }

        if let Some(tid) = p.trace_id {
            let trace_ok: Option<String> = conn
                .query_row(
                    "SELECT id FROM traces WHERE id = ?1 AND workspace_id = ?2",
                    params![tid, p.workspace_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if trace_ok.is_none() {
                return Err(FbError::NotFound("trace not found".to_string()));
            }
        }

        conn.execute(
            "INSERT INTO assertion_runs (id, project_id, workspace_id, trace_id, suite_name, fbt_source, passed, failed, inconclusive, report_json, junit_xml, sarif_json, html_report, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                p.id,
                p.project_id,
                p.workspace_id,
                p.trace_id,
                p.suite_name,
                p.fbt_source,
                p.passed,
                p.failed,
                p.inconclusive,
                p.report_json,
                p.junit_xml,
                p.sarif_json,
                p.html_report,
                p.created_at
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn list_project_assertion_runs(
        &self,
        project_id: &str,
        workspace_id: &str,
    ) -> FbResult<Vec<AssertionRunSummary>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, trace_id, suite_name, passed, failed, inconclusive, created_at
                 FROM assertion_runs
                 WHERE project_id = ?1 AND workspace_id = ?2
                 ORDER BY created_at DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![project_id, workspace_id], |row| {
                Ok(AssertionRunSummary {
                    id: row.get(0)?,
                    trace_id: row.get(1)?,
                    suite_name: row.get(2)?,
                    passed: row.get(3)?,
                    failed: row.get(4)?,
                    inconclusive: row.get(5)?,
                    created_at: row.get(6)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn list_trace_assertion_runs(&self, trace_id: &str) -> FbResult<Vec<AssertionRunSummary>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, trace_id, suite_name, passed, failed, inconclusive, created_at
                 FROM assertion_runs
                 WHERE trace_id = ?1
                 ORDER BY created_at DESC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![trace_id], |row| {
                Ok(AssertionRunSummary {
                    id: row.get(0)?,
                    trace_id: row.get(1)?,
                    suite_name: row.get(2)?,
                    passed: row.get(3)?,
                    failed: row.get(4)?,
                    inconclusive: row.get(5)?,
                    created_at: row.get(6)?,
                })
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn find_license_by_session_id(&self, session_id: &str) -> FbResult<Option<LicenseRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT id, key_hash, tier, email, seats, stripe_session_id, stripe_customer_id, stripe_subscription_id, active, issued_at, revoked_at
             FROM licenses WHERE stripe_session_id = ?1",
            params![session_id],
            row_to_license,
        )
        .optional()
        .map_err(db_err)
    }

    /// Insert a newly minted license hash (single-use enforced by UNIQUE constraint on `stripe_session_id`).
    ///
    /// Returns `Err(FbError::Validation("already_claimed"))` on duplicate `stripe_session_id`.
    pub fn insert_license(&self, p: NewLicenseParams<'_>) -> FbResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db_err)?;

        let res = tx.execute(
            "INSERT INTO licenses (id, key_hash, tier, email, seats, stripe_session_id, stripe_customer_id, stripe_subscription_id, active, issued_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, NULL)",
            params![
                p.id,
                p.key_hash,
                p.tier,
                p.email,
                p.seats,
                p.stripe_session_id,
                p.stripe_customer_id,
                p.stripe_subscription_id,
                p.issued_at
            ],
        );

        match res {
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                return Err(FbError::Validation("already_claimed".to_string()));
            }
            Err(e) => return Err(db_err(e)),
        }

        // Upgrade any workspace belonging to this email or Stripe customer/subscription
        tx.execute(
            "UPDATE workspaces
             SET tier = ?1,
                 active = 1,
                 stripe_customer_id = COALESCE(?2, stripe_customer_id),
                 stripe_subscription_id = COALESCE(?3, stripe_subscription_id)
             WHERE id IN (SELECT workspace_id FROM users WHERE email = ?4)
                OR (?2 IS NOT NULL AND stripe_customer_id = ?2)
                OR (?3 IS NOT NULL AND stripe_subscription_id = ?3)",
            params![
                p.tier,
                p.stripe_customer_id,
                p.stripe_subscription_id,
                p.email
            ],
        )
        .map_err(db_err)?;

        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Record a Stripe webhook event idempotently. Returns `Ok(true)` if newly inserted, `Ok(false)` if already seen.
    pub fn record_stripe_event_if_new(
        &self,
        event_id: &str,
        event_type: &str,
        received_at: i64,
        payload_summary: &str,
    ) -> FbResult<bool> {
        let conn = self.lock();
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO stripe_events (event_id, event_type, received_at, payload_summary)
                 VALUES (?1, ?2, ?3, ?4)",
                params![event_id, event_type, received_at, payload_summary],
            )
            .map_err(db_err)?;
        Ok(inserted > 0)
    }

    /// Link customer & subscription IDs observed on `checkout.session.completed` onto existing license & workspace records.
    pub fn link_checkout_session_ids(
        &self,
        session_id: &str,
        customer_id: Option<&str>,
        subscription_id: Option<&str>,
        email: Option<&str>,
    ) -> FbResult<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE licenses
             SET stripe_customer_id = COALESCE(?2, stripe_customer_id),
                 stripe_subscription_id = COALESCE(?3, stripe_subscription_id)
             WHERE stripe_session_id = ?1",
            params![session_id, customer_id, subscription_id],
        )
        .map_err(db_err)?;

        if let Some(em) = email {
            conn.execute(
                "UPDATE workspaces
                 SET stripe_customer_id = COALESCE(?1, stripe_customer_id),
                     stripe_subscription_id = COALESCE(?2, stripe_subscription_id)
                 WHERE id IN (SELECT workspace_id FROM users WHERE email = ?3)",
                params![customer_id, subscription_id, em],
            )
            .map_err(db_err)?;
        }
        Ok(())
    }

    /// Apply subscription lifecycle update (activation or revocation) across `licenses` and `workspaces`.
    ///
    /// Matches by `stripe_subscription_id`, `stripe_customer_id`, or normalized `email`.
    pub fn apply_subscription_status(
        &self,
        subscription_id: Option<&str>,
        customer_id: Option<&str>,
        email: Option<&str>,
        active: bool,
        revoked_at: Option<i64>,
    ) -> FbResult<usize> {
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(db_err)?;

        let active_i = i64::from(active);
        let mut affected = 0usize;

        if let Some(sub_id) = subscription_id {
            affected += tx
                .execute(
                    "UPDATE licenses
                     SET active = ?1,
                         revoked_at = ?2,
                         stripe_customer_id = COALESCE(?3, stripe_customer_id)
                     WHERE stripe_subscription_id = ?4",
                    params![active_i, revoked_at, customer_id, sub_id],
                )
                .map_err(db_err)?;
        }

        if affected == 0
            && let Some(cust_id) = customer_id
        {
            affected += tx
                .execute(
                    "UPDATE licenses
                     SET active = ?1,
                         revoked_at = ?2,
                         stripe_subscription_id = COALESCE(?3, stripe_subscription_id)
                     WHERE stripe_customer_id = ?4",
                    params![active_i, revoked_at, subscription_id, cust_id],
                )
                .map_err(db_err)?;
        }

        if affected == 0
            && let Some(em) = email
        {
            affected += tx
                .execute(
                    "UPDATE licenses
                     SET active = ?1,
                         revoked_at = ?2,
                         stripe_customer_id = COALESCE(?3, stripe_customer_id),
                         stripe_subscription_id = COALESCE(?4, stripe_subscription_id)
                     WHERE email = ?5",
                    params![active_i, revoked_at, customer_id, subscription_id, em],
                )
                .map_err(db_err)?;
        }

        // Update linked workspaces accordingly
        if !active {
            if let Some(sub_id) = subscription_id {
                tx.execute(
                    "UPDATE workspaces SET tier = 'free', active = 0
                     WHERE stripe_subscription_id = ?1
                        OR id IN (SELECT u.workspace_id FROM users u JOIN licenses l ON l.email = u.email WHERE l.stripe_subscription_id = ?1)",
                    params![sub_id],
                )
                .map_err(db_err)?;
            }
            if let Some(cust_id) = customer_id {
                tx.execute(
                    "UPDATE workspaces SET tier = 'free', active = 0
                     WHERE stripe_customer_id = ?1
                        OR id IN (SELECT u.workspace_id FROM users u JOIN licenses l ON l.email = u.email WHERE l.stripe_customer_id = ?1)",
                    params![cust_id],
                )
                .map_err(db_err)?;
            }
            if let Some(em) = email {
                tx.execute(
                    "UPDATE workspaces SET tier = 'free', active = 0
                     WHERE id IN (SELECT workspace_id FROM users WHERE email = ?1)",
                    params![em],
                )
                .map_err(db_err)?;
            }
        } else {
            if let Some(sub_id) = subscription_id {
                tx.execute(
                    "UPDATE workspaces SET active = 1, stripe_subscription_id = ?1
                     WHERE stripe_subscription_id = ?1
                        OR (?2 IS NOT NULL AND stripe_customer_id = ?2)",
                    params![sub_id, customer_id],
                )
                .map_err(db_err)?;
            }
            if let Some(em) = email {
                tx.execute(
                    "UPDATE workspaces
                     SET active = 1,
                         stripe_customer_id = COALESCE(?1, stripe_customer_id),
                         stripe_subscription_id = COALESCE(?2, stripe_subscription_id)
                     WHERE id IN (SELECT workspace_id FROM users WHERE email = ?3)",
                    params![customer_id, subscription_id, em],
                )
                .map_err(db_err)?;
            }
        }

        tx.commit().map_err(db_err)?;
        Ok(affected)
    }

    pub fn query_licenses(
        &self,
        email: Option<&str>,
        subscription_id: Option<&str>,
        session_id: Option<&str>,
    ) -> FbResult<Vec<LicenseRecord>> {
        let conn = self.lock();
        let mut out = Vec::new();
        if let Some(sid) = session_id {
            let mut stmt = conn
                .prepare(
                    "SELECT id, key_hash, tier, email, seats, stripe_session_id, stripe_customer_id, stripe_subscription_id, active, issued_at, revoked_at
                     FROM licenses WHERE stripe_session_id = ?1 ORDER BY issued_at DESC",
                )
                .map_err(db_err)?;
            for r in stmt
                .query_map(params![sid], row_to_license)
                .map_err(db_err)?
            {
                out.push(r.map_err(db_err)?);
            }
        } else if let Some(sub_id) = subscription_id {
            let mut stmt = conn
                .prepare(
                    "SELECT id, key_hash, tier, email, seats, stripe_session_id, stripe_customer_id, stripe_subscription_id, active, issued_at, revoked_at
                     FROM licenses WHERE stripe_subscription_id = ?1 ORDER BY issued_at DESC",
                )
                .map_err(db_err)?;
            for r in stmt
                .query_map(params![sub_id], row_to_license)
                .map_err(db_err)?
            {
                out.push(r.map_err(db_err)?);
            }
        } else if let Some(em) = email {
            let mut stmt = conn
                .prepare(
                    "SELECT id, key_hash, tier, email, seats, stripe_session_id, stripe_customer_id, stripe_subscription_id, active, issued_at, revoked_at
                     FROM licenses WHERE email = ?1 ORDER BY issued_at DESC",
                )
                .map_err(db_err)?;
            for r in stmt
                .query_map(params![em], row_to_license)
                .map_err(db_err)?
            {
                out.push(r.map_err(db_err)?);
            }
        }
        Ok(out)
    }

    /// Return the highest active license tier for `email` (used when a buyer registers after checkout).
    pub fn highest_active_tier_for_email(&self, email: &str) -> FbResult<Option<String>> {
        let list = self.query_licenses(Some(email), None, None)?;
        let mut best_rank = 0u8;
        let mut best_tier: Option<String> = None;
        for lic in list {
            if !lic.active {
                continue;
            }
            let rank = tier_rank(&lic.tier);
            if rank > best_rank {
                best_rank = rank;
                best_tier = Some(lic.tier);
            }
        }
        Ok(best_tier)
    }

    /// Read raw stored values from `licenses` for auditing/test assertions (never returns a raw key because none is stored).
    pub fn count_licenses_containing_substring(&self, needle: &str) -> FbResult<i64> {
        let conn = self.lock();
        let pattern = format!("%{needle}%");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM licenses
                 WHERE key_hash LIKE ?1 OR id LIKE ?1 OR email LIKE ?1
                    OR COALESCE(stripe_session_id, '') LIKE ?1",
                params![pattern],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        Ok(count)
    }

    /// Count audit log entries matching `action` (useful for verification tests).
    pub fn count_audit_events(&self, action: &str) -> FbResult<i64> {
        let conn = self.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = ?1",
                params![action],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        Ok(count)
    }
}

pub fn tier_rank(tier: &str) -> u8 {
    match tier.to_ascii_lowercase().as_str() {
        "pro" => 1,
        "team" => 2,
        "site" => 3,
        _ => 0,
    }
}

fn row_to_workspace(row: &rusqlite::Row<'_>) -> rusqlite::Result<WorkspaceRecord> {
    Ok(WorkspaceRecord {
        id: row.get(0)?,
        name: row.get(1)?,
        slug: row.get(2)?,
        tier: row.get(3)?,
        active: row.get::<_, i64>(4)? != 0,
        stripe_customer_id: row.get(5)?,
        stripe_subscription_id: row.get(6)?,
        created_at: row.get(7)?,
    })
}

fn row_to_trace(row: &rusqlite::Row<'_>) -> rusqlite::Result<TraceRecord> {
    Ok(TraceRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        workspace_id: row.get(2)?,
        schema_id: row.get(3)?,
        share_token: row.get(4)?,
        filename: row.get(5)?,
        format: row.get(6)?,
        frame_count: row.get(7)?,
        duration_ns: row.get(8)?,
        payload_blob: row.get(9)?,
        stats_json: row.get(10)?,
        created_at: row.get(11)?,
    })
}

fn row_to_license(row: &rusqlite::Row<'_>) -> rusqlite::Result<LicenseRecord> {
    Ok(LicenseRecord {
        id: row.get(0)?,
        key_hash: row.get(1)?,
        tier: row.get(2)?,
        email: row.get(3)?,
        seats: row.get(4)?,
        stripe_session_id: row.get(5)?,
        stripe_customer_id: row.get(6)?,
        stripe_subscription_id: row.get(7)?,
        active: row.get::<_, i64>(8)? != 0,
        issued_at: row.get(9)?,
        revoked_at: row.get(10)?,
    })
}

fn db_err(e: rusqlite::Error) -> FbError {
    FbError::Transport(format!("database error: {e}"))
}
