//! SQLite storage: scan history, detections, quarantine metadata, allowlist and behavior alerts.
//!
//! One connection guarded by a mutex is shared by all threads. WAL mode plus a
//! busy timeout lets the CLI and desktop app use the same database concurrently.

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use crate::behavior::BehaviorAlert;
use crate::core::quarantiner::QuarantineItem;
use crate::scanner::verdict::Severity;

const SCHEMA_V1: &str = "
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type TEXT NOT NULL,
    targets TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    threats_found INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running'
);
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT,
    verdict TEXT NOT NULL,
    detection_name TEXT NOT NULL,
    engine TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    detected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_detections_sha256 ON detections(sha256);
CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY,
    original_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    detection TEXT NOT NULL,
    quarantined_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS allowlist (
    sha256 TEXT PRIMARY KEY,
    note TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS behavior_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pid INTEGER,
    process_name TEXT NOT NULL,
    exe TEXT,
    command_line TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    action TEXT NOT NULL,
    detected_at TEXT NOT NULL
);
";

pub struct Database {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanRecord {
    pub id: i64,
    pub scan_type: String,
    pub targets: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub files_scanned: i64,
    pub threats_found: i64,
    pub status: String,
}

/// A detection about to be stored.
#[derive(Debug, Clone)]
pub struct NewDetection<'a> {
    pub scan_id: Option<i64>,
    pub file_path: &'a str,
    pub sha256: Option<&'a str>,
    pub verdict: &'a str,
    pub detection_name: &'a str,
    pub engine: &'a str,
    pub details: &'a str,
    pub action: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectionRecord {
    pub id: i64,
    pub scan_id: Option<i64>,
    pub file_path: String,
    pub sha256: Option<String>,
    pub verdict: String,
    pub detection_name: String,
    pub engine: String,
    pub details: String,
    pub action: String,
    pub detected_at: String,
}

/// A file that was scanned clean, identified by its metadata at scan time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedFile {
    pub path: String,
    pub size: u64,
    /// Last-modified time in nanoseconds since the Unix epoch.
    pub modified_ns: i64,
    /// Creation time, where the file system records it.
    pub created_ns: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AllowlistEntry {
    pub sha256: String,
    pub note: String,
    pub added_at: String,
}

fn now() -> String {
    Utc::now().to_rfc3339()
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open database {}", path.display()))?;
        Self::configure(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::configure(Connection::open_in_memory()?)
    }

    fn configure(conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))?;
        // journal_mode returns the resulting mode as a row ("wal", or "memory" for in-memory DBs).
        let _mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// A panic while holding the lock cannot corrupt SQLite state, so recover from poisoning.
    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // ---- scans -------------------------------------------------------------

    pub fn start_scan(&self, scan_type: &str, targets: &[PathBuf]) -> Result<i64> {
        let targets = targets
            .iter()
            .map(|t| t.display().to_string())
            .collect::<Vec<_>>()
            .join("; ");
        let conn = self.conn();
        conn.execute(
            "INSERT INTO scans (scan_type, targets, started_at) VALUES (?1, ?2, ?3)",
            params![scan_type, targets, now()],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn finish_scan(
        &self,
        scan_id: i64,
        files_scanned: usize,
        threats_found: usize,
        status: &str,
    ) -> Result<()> {
        self.conn().execute(
            "UPDATE scans SET finished_at = ?1, files_scanned = ?2, threats_found = ?3, status = ?4
             WHERE id = ?5",
            params![
                now(),
                files_scanned as i64,
                threats_found as i64,
                status,
                scan_id
            ],
        )?;
        Ok(())
    }

    pub fn recent_scans(&self, limit: usize) -> Result<Vec<ScanRecord>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, scan_type, targets, started_at, finished_at, files_scanned, threats_found, status
             FROM scans ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(ScanRecord {
                id: row.get(0)?,
                scan_type: row.get(1)?,
                targets: row.get(2)?,
                started_at: row.get(3)?,
                finished_at: row.get(4)?,
                files_scanned: row.get(5)?,
                threats_found: row.get(6)?,
                status: row.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---- detections --------------------------------------------------------

    pub fn record_detection(&self, detection: &NewDetection<'_>) -> Result<i64> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO detections
                (scan_id, file_path, sha256, verdict, detection_name, engine, details, action, detected_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                detection.scan_id,
                detection.file_path,
                detection.sha256,
                detection.verdict,
                detection.detection_name,
                detection.engine,
                detection.details,
                detection.action,
                now()
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_detection_action(&self, detection_id: i64, action: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE detections SET action = ?1 WHERE id = ?2",
            params![action, detection_id],
        )?;
        Ok(())
    }

    fn map_detection(row: &rusqlite::Row<'_>) -> rusqlite::Result<DetectionRecord> {
        Ok(DetectionRecord {
            id: row.get(0)?,
            scan_id: row.get(1)?,
            file_path: row.get(2)?,
            sha256: row.get(3)?,
            verdict: row.get(4)?,
            detection_name: row.get(5)?,
            engine: row.get(6)?,
            details: row.get(7)?,
            action: row.get(8)?,
            detected_at: row.get(9)?,
        })
    }

    pub fn recent_detections(&self, limit: usize) -> Result<Vec<DetectionRecord>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, scan_id, file_path, sha256, verdict, detection_name, engine, details, action, detected_at
             FROM detections ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], Self::map_detection)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get_detection(&self, detection_id: i64) -> Result<Option<DetectionRecord>> {
        let conn = self.conn();
        let record = conn
            .query_row(
                "SELECT id, scan_id, file_path, sha256, verdict, detection_name, engine, details, action, detected_at
                 FROM detections WHERE id = ?1",
                params![detection_id],
                Self::map_detection,
            )
            .optional()?;
        Ok(record)
    }

    pub fn count_detections(&self) -> Result<i64> {
        Ok(self
            .conn()
            .query_row("SELECT COUNT(*) FROM detections", [], |row| row.get(0))?)
    }

    // ---- quarantine --------------------------------------------------------

    pub fn insert_quarantine(&self, item: &QuarantineItem) -> Result<()> {
        self.conn().execute(
            "INSERT INTO quarantine (id, original_path, sha256, size, detection, quarantined_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                item.id,
                item.original_path,
                item.sha256,
                item.size as i64,
                item.detection,
                item.quarantined_at
            ],
        )?;
        Ok(())
    }

    fn map_quarantine(row: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineItem> {
        let size: i64 = row.get(3)?;
        Ok(QuarantineItem {
            id: row.get(0)?,
            original_path: row.get(1)?,
            sha256: row.get(2)?,
            size: size.max(0) as u64,
            detection: row.get(4)?,
            quarantined_at: row.get(5)?,
        })
    }

    pub fn get_quarantine(&self, id: &str) -> Result<Option<QuarantineItem>> {
        let conn = self.conn();
        let item = conn
            .query_row(
                "SELECT id, original_path, sha256, size, detection, quarantined_at
                 FROM quarantine WHERE id = ?1",
                params![id],
                Self::map_quarantine,
            )
            .optional()?;
        Ok(item)
    }

    pub fn list_quarantine(&self) -> Result<Vec<QuarantineItem>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, original_path, sha256, size, detection, quarantined_at
             FROM quarantine ORDER BY quarantined_at DESC",
        )?;
        let rows = stmt.query_map([], Self::map_quarantine)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn remove_quarantine(&self, id: &str) -> Result<()> {
        self.conn()
            .execute("DELETE FROM quarantine WHERE id = ?1", params![id])?;
        Ok(())
    }

    // ---- scan cache (Boost mode) --------------------------------------------

    /// Clean-file records made with the engine identified by `fingerprint`.
    pub fn load_scan_cache(&self, fingerprint: &str) -> Result<Vec<CachedFile>> {
        let conn = self.conn();
        let mut statement = conn.prepare(
            "SELECT path, size, modified_ns, created_ns FROM scan_cache WHERE fingerprint = ?1",
        )?;
        let rows = statement.query_map(params![fingerprint], |row| {
            Ok(CachedFile {
                path: row.get(0)?,
                size: row.get::<_, i64>(1)? as u64,
                modified_ns: row.get(2)?,
                created_ns: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Stores clean-file records in one transaction and drops records made by any other
    /// engine version (they can never be used again).
    pub fn store_scan_cache(&self, fingerprint: &str, files: &[CachedFile]) -> Result<()> {
        let mut conn = self.conn();
        let transaction = conn.transaction()?;
        transaction.execute(
            "DELETE FROM scan_cache WHERE fingerprint <> ?1",
            params![fingerprint],
        )?;
        {
            let mut insert = transaction.prepare(
                "INSERT INTO scan_cache (path, size, modified_ns, created_ns, fingerprint, scanned_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(path) DO UPDATE SET size = excluded.size,
                     modified_ns = excluded.modified_ns, created_ns = excluded.created_ns,
                     fingerprint = excluded.fingerprint, scanned_at = excluded.scanned_at",
            )?;
            let scanned_at = now();
            for file in files {
                insert.execute(params![
                    file.path,
                    file.size as i64,
                    file.modified_ns,
                    file.created_ns,
                    fingerprint,
                    scanned_at
                ])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Forgets a path (e.g. after it was detected), so it is always rescanned.
    pub fn forget_scan_cache_path(&self, path: &str) -> Result<()> {
        self.conn()
            .execute("DELETE FROM scan_cache WHERE path = ?1", params![path])?;
        Ok(())
    }

    pub fn clear_scan_cache(&self) -> Result<usize> {
        Ok(self.conn().execute("DELETE FROM scan_cache", [])?)
    }

    // ---- allowlist ---------------------------------------------------------

    pub fn add_allowlist(&self, sha256: &str, note: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO allowlist (sha256, note, added_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(sha256) DO UPDATE SET note = excluded.note",
            params![sha256.to_ascii_lowercase(), note, now()],
        )?;
        Ok(())
    }

    pub fn remove_allowlist(&self, sha256: &str) -> Result<bool> {
        let removed = self.conn().execute(
            "DELETE FROM allowlist WHERE sha256 = ?1",
            params![sha256.to_ascii_lowercase()],
        )?;
        Ok(removed > 0)
    }

    /// SHA-256 values the user marked as safe.
    pub fn allowlist(&self) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT sha256 FROM allowlist")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn allowlist_entries(&self) -> Result<Vec<AllowlistEntry>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT sha256, note, added_at FROM allowlist ORDER BY added_at DESC")?;
        let rows = stmt.query_map([], |row| {
            Ok(AllowlistEntry {
                sha256: row.get(0)?,
                note: row.get(1)?,
                added_at: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---- behavior alerts ---------------------------------------------------

    pub fn record_behavior_alert(&self, alert: &BehaviorAlert) -> Result<i64> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO behavior_alerts
                (pid, process_name, exe, command_line, rule, severity, description, action, detected_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                alert.pid.map(i64::from),
                alert.process_name,
                alert.exe,
                alert.command_line,
                alert.rule,
                alert.severity.as_str(),
                alert.description,
                alert.action,
                alert.detected_at
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn recent_behavior_alerts(&self, limit: usize) -> Result<Vec<BehaviorAlert>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT pid, process_name, exe, command_line, rule, severity, description, action, detected_at
             FROM behavior_alerts ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let pid: Option<i64> = row.get(0)?;
            let severity: String = row.get(5)?;
            Ok(BehaviorAlert {
                pid: pid.and_then(|p| u32::try_from(p).ok()),
                process_name: row.get(1)?,
                exe: row.get(2)?,
                command_line: row.get(3)?,
                rule: row.get(4)?,
                severity: Severity::parse(&severity).unwrap_or(Severity::Medium),
                description: row.get(6)?,
                action: row.get(7)?,
                detected_at: row.get(8)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

fn migrate(conn: &Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version < 1 {
        conn.execute_batch(&format!(
            "BEGIN;\n{SCHEMA_V1}\nPRAGMA user_version = 1;\nCOMMIT;"
        ))
        .context("failed to create database schema")?;
    }
    if version < 2 {
        conn.execute_batch(&format!(
            "BEGIN;\n{SCHEMA_V2}\nPRAGMA user_version = 2;\nCOMMIT;"
        ))
        .context("failed to upgrade database schema to version 2")?;
    }
    // Future migrations: `if version < 3 { ... PRAGMA user_version = 3; }`
    Ok(())
}

/// Version 2: files known to be clean, so Boost mode can skip unchanged files.
const SCHEMA_V2: &str = "
CREATE TABLE IF NOT EXISTS scan_cache (
    path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    modified_ns INTEGER NOT NULL,
    created_ns INTEGER,
    fingerprint TEXT NOT NULL,
    scanned_at TEXT NOT NULL
);
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_and_detection_roundtrip() {
        let db = Database::open_in_memory().unwrap();
        let scan_id = db.start_scan("quick", &[PathBuf::from("/tmp")]).unwrap();
        let detection_id = db
            .record_detection(&NewDetection {
                scan_id: Some(scan_id),
                file_path: "/tmp/x",
                sha256: Some("ab"),
                verdict: "malicious",
                detection_name: "Test",
                engine: "hash",
                details: "",
                action: "reported",
            })
            .unwrap();
        db.finish_scan(scan_id, 10, 1, "completed").unwrap();

        let scans = db.recent_scans(5).unwrap();
        assert_eq!(scans[0].files_scanned, 10);
        assert_eq!(scans[0].status, "completed");
        let detection = db.get_detection(detection_id).unwrap().unwrap();
        assert_eq!(detection.detection_name, "Test");
        assert_eq!(db.count_detections().unwrap(), 1);
    }

    #[test]
    fn allowlist_is_case_insensitive() {
        let db = Database::open_in_memory().unwrap();
        db.add_allowlist(&"AB".repeat(32), "fp").unwrap();
        assert_eq!(db.allowlist().unwrap(), vec!["ab".repeat(32)]);
        assert!(db.remove_allowlist(&"ab".repeat(32)).unwrap());
    }
}
