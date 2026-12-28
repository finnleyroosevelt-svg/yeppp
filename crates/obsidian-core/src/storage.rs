use obsidian_common::{ConnectionEvent, FirewallRule, ObsidianError, PendingDecision, Result};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    fn run_migrations(conn: &Connection) -> Result<()> {
        // Wrap all migrations in a transaction for atomicity
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        let result = Self::run_migrations_inner(conn);
        match result {
            Ok(()) => {
                conn.execute_batch("COMMIT;")
                    .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    fn run_migrations_inner(conn: &Connection) -> Result<()> {
        // Ensure meta table exists for version tracking
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )
        .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;

        // Read current version
        let current: i64 = conn
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |r| r.get::<_, String>(0),
            )
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);

        // Migration 1: create base tables
        if current < 1 {
            conn.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS rules (
                    id TEXT PRIMARY KEY,
                    json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pending (
                    id TEXT PRIMARY KEY,
                    json TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                "#,
            )
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('schema_version', '1') ON CONFLICT(key) DO UPDATE SET value='1'",
                [],
            )
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        }

        // Future migrations go here with incremental version checks

        Ok(())
    }

    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(ObsidianError::Io)?;
        }
        let conn = Connection::open(path).map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;

        // Integrity check: fail closed on corrupt database
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        if integrity != "ok" {
            return Err(ObsidianError::Sqlite(format!(
                "database integrity check failed: {}",
                integrity
            )));
        }

        // Run versioned migrations (transactional)
        Self::run_migrations(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn in_memory() -> Result<Self> {
        let conn =
            Connection::open_in_memory().map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        Self::run_migrations(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn save_rule(&self, rule: &FirewallRule) -> Result<()> {
        let json = serde_json::to_string(rule).map_err(ObsidianError::Serde)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO rules (id, json, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at",
            params![rule.id.to_string(), json, rule.updated_at.to_rfc3339()],
        )
        .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        Ok(())
    }

    pub fn delete_rule(&self, id: uuid::Uuid) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM rules WHERE id=?1", params![id.to_string()])
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        Ok(())
    }

    pub fn load_rules(&self) -> Result<Vec<FirewallRule>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT json FROM rules")
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
            let rule: FirewallRule = serde_json::from_str(&s)
                .map_err(|e| ObsidianError::Sqlite(format!("corrupt stored rule: {}", e)))?;
            out.push(rule);
        }
        Ok(out)
    }

    pub fn append_event(&self, ev: &ConnectionEvent) -> Result<()> {
        let json = serde_json::to_string(ev).map_err(ObsidianError::Serde)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO events (id, ts, json) VALUES (?1, ?2, ?3)",
            params![ev.id.to_string(), ev.timestamp.to_rfc3339(), json],
        )
        .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        // prune to last 10000
        conn.execute(
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY ts DESC LIMIT 10000)",
            [],
        )
        .ok();
        Ok(())
    }

    pub fn load_events(
        &self,
        since: Option<chrono::DateTime<chrono::Utc>>,
        limit: usize,
    ) -> Result<Vec<ConnectionEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT json, ts FROM events ORDER BY ts DESC LIMIT ?1")
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let (s, ts) = r.map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
            if let Some(since) = since {
                if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&ts) {
                    if t < since {
                        continue;
                    }
                }
            }
            let ev: ConnectionEvent = serde_json::from_str(&s)
                .map_err(|e| ObsidianError::Sqlite(format!("corrupt stored event: {}", e)))?;
            out.push(ev);
        }
        out.reverse();
        Ok(out)
    }

    pub fn save_pending(&self, p: &PendingDecision) -> Result<()> {
        let json = serde_json::to_string(p).map_err(ObsidianError::Serde)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO pending (id, json, expires_at) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET json=excluded.json, expires_at=excluded.expires_at",
            params![p.id.to_string(), json, p.expires_at.to_rfc3339()],
        )
        .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        Ok(())
    }

    pub fn delete_pending(&self, id: uuid::Uuid) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM pending WHERE id=?1", params![id.to_string()])
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        Ok(())
    }

    pub fn load_pending(&self) -> Result<Vec<PendingDecision>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT json FROM pending")
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
            let p: PendingDecision = serde_json::from_str(&s).map_err(|e| {
                ObsidianError::Sqlite(format!("corrupt stored pending decision: {}", e))
            })?;
            out.push(p);
        }
        Ok(out)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )
        .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT value FROM meta WHERE key=?1")
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        let mut rows = stmt
            .query(params![key])
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| ObsidianError::Sqlite(e.to_string()))?
        {
            Ok(Some(
                row.get(0)
                    .map_err(|e| ObsidianError::Sqlite(e.to_string()))?,
            ))
        } else {
            Ok(None)
        }
    }
}
