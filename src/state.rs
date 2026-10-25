//! §1.5 / §12.4 SQLite state store. Versioned transactional migrations.
//! Cursor + event watermarks commit atomically in one transaction (§6.3).

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use std::fs::OpenOptions;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::domain::{rfc3339_utc, Event, EventTuple, Occurrence, Status, Vulnerability};
use crate::error::{Result, SyncError};

const SCHEMA_VERSION: i64 = 3;

/// Keep SQL batch expansion bounded even for unusually large same-time groups.
const DELTA_BATCH_ROWS: usize = 256;
// shortcut: oversized timestamp groups abort; use occurrence-scoped staging if these limits are reached.
const DELTA_BATCH_MAX_ROWS: usize = 4096;
const DELTA_BATCH_MAX_BYTES: usize = 64 * 1024 * 1024;

// v2: make endpoint_id nullable (DefectDojo V3_FEATURE_LOCATIONS disables endpoint writes).
const V2: &str = r#"
CREATE TABLE machine_mapping_new (
    machine_id TEXT PRIMARY KEY,
    product_id INTEGER NOT NULL,
    engagement_id INTEGER NOT NULL,
    test_id INTEGER NOT NULL,
    endpoint_id INTEGER,
    original_hostname TEXT,
    sanitised_hostname TEXT NOT NULL,
    os_platform TEXT,
    os_version TEXT,
    last_inventory_snapshot_id TEXT,
    deactivated_at TEXT,
    updated_at TEXT NOT NULL
);
INSERT INTO machine_mapping_new
    SELECT machine_id, product_id, engagement_id, test_id, endpoint_id,
           original_hostname, sanitised_hostname, os_platform, os_version,
           last_inventory_snapshot_id, deactivated_at, updated_at
    FROM machine_mapping;
DROP TABLE machine_mapping;
ALTER TABLE machine_mapping_new RENAME TO machine_mapping;
"#;

const V3: &str = r#"
CREATE TABLE delta_event_stage (
    seq INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    occurrence_key TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    event_timestamp TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_status TEXT NOT NULL,
    rbac_group TEXT,
    comparison_hash TEXT NOT NULL,
    row_json TEXT NOT NULL
);
CREATE INDEX delta_event_stage_order
    ON delta_event_stage(run_id, machine_id, event_timestamp, event_id, event_status);

CREATE TABLE delta_watermark_stage (
    run_id TEXT NOT NULL,
    occurrence_key TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    software_vendor TEXT,
    software_name TEXT,
    software_version TEXT,
    cve_id TEXT,
    last_event_timestamp TEXT NOT NULL,
    last_event_id TEXT NOT NULL,
    last_event_status TEXT NOT NULL,
    PRIMARY KEY(run_id, occurrence_key)
);
"#;

const V1: &str = r#"
CREATE TABLE cursor_state (
    name TEXT PRIMARY KEY,
    value TEXT,
    last_successful_poll_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE machine_mapping (
    machine_id TEXT PRIMARY KEY,
    product_id INTEGER NOT NULL,
    engagement_id INTEGER NOT NULL,
    test_id INTEGER NOT NULL,
    endpoint_id INTEGER,
    original_hostname TEXT,
    sanitised_hostname TEXT NOT NULL,
    os_platform TEXT,
    os_version TEXT,
    last_inventory_snapshot_id TEXT,
    deactivated_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE finding_mapping (
    occurrence_key TEXT PRIMARY KEY,
    identity_version INTEGER NOT NULL,
    machine_id TEXT NOT NULL,
    software_vendor TEXT,
    software_name TEXT,
    software_version TEXT,
    cve_id TEXT,
    finding_id INTEGER,
    last_event_timestamp TEXT,
    last_event_id TEXT,
    last_event_status TEXT,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(machine_id) REFERENCES machine_mapping(machine_id)
);

CREATE TABLE sync_run (
    run_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    outcome TEXT NOT NULL,
    cursor_before TEXT,
    cursor_after TEXT,
    safe_error_code TEXT
);
"#;

#[derive(Clone)]
pub struct State {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
pub struct MachineMapping {
    pub machine_id: String,
    pub product_id: i64,
    pub engagement_id: i64,
    pub test_id: i64,
    pub endpoint_id: Option<i64>,
    pub original_hostname: Option<String>,
    pub sanitised_hostname: String,
    pub os_platform: Option<String>,
    pub os_version: Option<String>,
    pub snapshot: Option<String>,
    pub deactivated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct FindingMapping {
    pub finding_id: Option<i64>,
    pub last_event: Option<EventTuple>,
}

#[derive(Debug, Clone)]
pub struct Watermark {
    pub occ: Occurrence,
    pub tuple: EventTuple,
}

#[derive(Debug)]
pub struct StagedEvent {
    pub event: Event,
    pub row: Vulnerability,
}

#[cfg(unix)]
fn chmod_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| SyncError::StateFile(format!("cannot restrict {}: {e}", path.display())))
}

fn prepare_state_db(path: &Path) -> Result<()> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _file = options
        .open(path)
        .map_err(|e| SyncError::StateFile(format!("cannot open {}: {e}", path.display())))?;
    #[cfg(unix)]
    chmod_0600(path)?;
    Ok(())
}

fn event_timestamp(timestamp: DateTime<Utc>) -> String {
    timestamp.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

fn parse_stored(s: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| SyncError::Data(format!("invalid stored timestamp: {s}")))
}

fn parse_opt(s: Option<String>) -> Result<Option<DateTime<Utc>>> {
    s.map(|v| parse_stored(&v)).transpose()
}

fn write_cursor(
    tx: &rusqlite::Transaction,
    cursor_after: Option<DateTime<Utc>>,
    poll_at: DateTime<Utc>,
) -> Result<()> {
    let now = rfc3339_utc(poll_at);
    let cursor = cursor_after.map(rfc3339_utc);
    tx.execute(
        "INSERT INTO cursor_state(name, value, last_successful_poll_at, updated_at)
         VALUES ('delta', ?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET
            value = COALESCE(?1, cursor_state.value),
            last_successful_poll_at = ?2,
            updated_at = ?3",
        params![cursor, now, now],
    )?;
    Ok(())
}

impl State {
    pub fn open(path: &Path) -> Result<State> {
        prepare_state_db(path)?;
        let conn = Connection::open(path)?;
        let s = Self::init(conn)?;
        // New WAL/SHM files inherit DB permissions; restrict any existing siblings too.
        #[cfg(unix)]
        {
            for suffix in ["-wal", "-shm"] {
                let mut p = path.as_os_str().to_os_string();
                p.push(suffix);
                let p = PathBuf::from(p);
                if p.exists() {
                    chmod_0600(&p)?;
                }
            }
        }
        Ok(s)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<State> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<State> {
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        let s = State {
            conn: Arc::new(Mutex::new(conn)),
        };
        s.migrate()?;
        s.conn
            .lock()
            .expect("state mutex poisoned")
            .pragma_update(None, "journal_mode", "WAL")?;
        Ok(s)
    }

    /// Versioned, transactional migrations (§1.5).
    fn migrate(&self) -> Result<()> {
        let mut conn = self.conn.lock().expect("state mutex poisoned");
        let has_version_table: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_version')",
            [],
            |row| row.get(0),
        )?;
        let version: i64 = if has_version_table {
            conn.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |row| row.get(0),
            )?
        } else {
            0
        };
        if version > SCHEMA_VERSION {
            return Err(SyncError::Config(format!(
                "state schema version {version} is newer than supported version {SCHEMA_VERSION}; upgrade dxdds before opening this database"
            )));
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );",
        )?;
        if version < 1 {
            let tx = conn.transaction()?;
            tx.execute_batch(V1)?;
            tx.execute(
                "INSERT INTO schema_version(version, applied_at) VALUES (1, ?1)",
                params![rfc3339_utc(Utc::now())],
            )?;
            tx.commit()?;
        }
        if version < 2 {
            let tx = conn.transaction()?;
            tx.execute_batch(V2)?;
            tx.execute(
                "INSERT INTO schema_version(version, applied_at) VALUES (2, ?1)",
                params![rfc3339_utc(Utc::now())],
            )?;
            tx.commit()?;
        }
        if version < 3 {
            let tx = conn.transaction()?;
            tx.execute_batch(V3)?;
            tx.execute(
                "INSERT INTO schema_version(version, applied_at) VALUES (3, ?1)",
                params![rfc3339_utc(Utc::now())],
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ cursor

    pub fn get_cursor(&self) -> Result<Option<DateTime<Utc>>> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        let raw: Option<Option<String>> = conn
            .query_row(
                "SELECT value FROM cursor_state WHERE name = 'delta'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        parse_opt(raw.flatten())
    }

    /// §1.4 step 5: persist the bootstrap cursor. Never overwrites (monotonic).
    pub fn persist_initial_cursor(&self, cursor: DateTime<Utc>, now: DateTime<Utc>) -> Result<()> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        conn.execute(
            "INSERT OR IGNORE INTO cursor_state(name, value, last_successful_poll_at, updated_at)
             VALUES ('delta', ?1, NULL, ?2)",
            params![rfc3339_utc(cursor), rfc3339_utc(now)],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub fn commit_delta(
        &self,
        cursor_after: Option<DateTime<Utc>>,
        poll_at: DateTime<Utc>,
        watermarks: &[Watermark],
    ) -> Result<()> {
        let run_id = uuid::Uuid::new_v4().to_string();
        self.delta_record_watermarks(&run_id, watermarks)?;
        self.commit_staged_delta(&run_id, cursor_after, poll_at)
    }

    // ------------------------------------------------------ delta staging

    pub fn delta_stage_reset(&self) -> Result<()> {
        let mut conn = self.conn.lock().expect("state mutex poisoned");
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM delta_event_stage", [])?;
        tx.execute("DELETE FROM delta_watermark_stage", [])?;
        tx.commit()?;
        Ok(())
    }

    pub fn delta_stage_page(&self, run_id: &str, events: &[StagedEvent]) -> Result<()> {
        let mut conn = self.conn.lock().expect("state mutex poisoned");
        let tx = conn.transaction()?;
        for staged in events {
            let event = &staged.event;
            let machine_id = staged
                .row
                .occurrence()
                .ok_or_else(|| SyncError::Data("staged event missing device id".into()))?
                .machine_id
                .to_lowercase();
            let row_json = serde_json::to_string(&staged.row)
                .map_err(|_| SyncError::Data("cannot serialize staged event".into()))?;
            tx.execute(
                "INSERT INTO delta_event_stage(
                    run_id, occurrence_key, machine_id, event_timestamp, event_id,
                    event_status, rbac_group, comparison_hash, row_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    run_id,
                    event.key,
                    machine_id,
                    event_timestamp(event.ts),
                    event.id,
                    event.status.as_str(),
                    event.rbac_group,
                    event.comparison_hash,
                    row_json
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delta_machines(&self, run_id: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT DISTINCT machine_id FROM delta_event_stage WHERE run_id = ?1 ORDER BY machine_id",
        )?;
        let rows = stmt.query_map(params![run_id], |row| row.get(0))?;
        rows.map(|row| row.map_err(Into::into)).collect()
    }

    /// Return ordered batches without splitting any same-timestamp RBAC group.
    pub fn delta_event_batch(
        &self,
        run_id: &str,
        machine_id: &str,
        after: Option<DateTime<Utc>>,
    ) -> Result<Vec<StagedEvent>> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        let after_ts = after.map(event_timestamp);
        let end_ts: Option<String> = conn.query_row(
            "SELECT MAX(event_timestamp) FROM (
                SELECT event_timestamp FROM delta_event_stage
                WHERE run_id = ?1 AND machine_id = ?2
                  AND (?3 IS NULL OR event_timestamp > ?3)
                ORDER BY event_timestamp, event_id, event_status, seq LIMIT ?4
             )",
            params![run_id, machine_id, after_ts, DELTA_BATCH_ROWS],
            |row| row.get(0),
        )?;
        let Some(end_ts) = end_ts else {
            return Ok(Vec::new());
        };
        let (count, bytes): (usize, usize) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(row_json AS BLOB))), 0)
             FROM delta_event_stage
             WHERE run_id = ?1 AND machine_id = ?2
               AND (?3 IS NULL OR event_timestamp > ?3) AND event_timestamp <= ?4",
            params![run_id, machine_id, after_ts, end_ts],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if count > DELTA_BATCH_MAX_ROWS || bytes > DELTA_BATCH_MAX_BYTES {
            return Err(SyncError::Abort(
                "delta batch exceeds safe row/byte limit; cursor unchanged".into(),
            ));
        }
        let mut stmt = conn.prepare(
            "SELECT occurrence_key, machine_id, event_timestamp, event_id, event_status,
                    rbac_group, comparison_hash, row_json
             FROM delta_event_stage
             WHERE run_id = ?1 AND machine_id = ?2
               AND (?3 IS NULL OR event_timestamp > ?3) AND event_timestamp <= ?4
             ORDER BY event_timestamp, event_id, event_status, seq",
        )?;
        let rows = stmt.query_map(
            params![run_id, machine_id, after_ts, end_ts],
            staged_from_row,
        )?;
        rows.map(|row| row.map_err(Into::into).and_then(|event| event))
            .collect()
    }

    pub fn delta_record_watermarks(&self, run_id: &str, watermarks: &[Watermark]) -> Result<()> {
        let mut conn = self.conn.lock().expect("state mutex poisoned");
        let tx = conn.transaction()?;
        for watermark in watermarks {
            tx.execute(
                "INSERT INTO delta_watermark_stage(
                    run_id, occurrence_key, machine_id, software_vendor, software_name,
                    software_version, cve_id, last_event_timestamp, last_event_id, last_event_status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(run_id, occurrence_key) DO UPDATE SET
                    last_event_timestamp = excluded.last_event_timestamp,
                    last_event_id = excluded.last_event_id,
                    last_event_status = excluded.last_event_status",
                params![
                    run_id,
                    watermark.occ.key(),
                    watermark.occ.machine_id,
                    watermark.occ.vendor,
                    watermark.occ.name,
                    watermark.occ.version,
                    watermark.occ.cve,
                    event_timestamp(watermark.tuple.0),
                    watermark.tuple.1,
                    watermark.tuple.2
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn commit_staged_delta(
        &self,
        run_id: &str,
        cursor_after: Option<DateTime<Utc>>,
        poll_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut conn = self.conn.lock().expect("state mutex poisoned");
        let tx = conn.transaction()?;
        write_cursor(&tx, cursor_after, poll_at)?;
        let now = rfc3339_utc(poll_at);
        tx.execute(
            "INSERT INTO finding_mapping(
                occurrence_key, identity_version, machine_id, software_vendor, software_name,
                software_version, cve_id, last_event_timestamp, last_event_id,
                last_event_status, updated_at)
             SELECT occurrence_key, 1, machine_id, software_vendor, software_name,
                    software_version, cve_id, last_event_timestamp, last_event_id,
                    last_event_status, ?2
             FROM delta_watermark_stage WHERE run_id = ?1
             ON CONFLICT(occurrence_key) DO UPDATE SET
                last_event_timestamp = excluded.last_event_timestamp,
                last_event_id = excluded.last_event_id,
                last_event_status = excluded.last_event_status,
                updated_at = excluded.updated_at",
            params![run_id, now],
        )?;
        tx.execute(
            "DELETE FROM delta_event_stage WHERE run_id = ?1",
            params![run_id],
        )?;
        tx.execute(
            "DELETE FROM delta_watermark_stage WHERE run_id = ?1",
            params![run_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    // ----------------------------------------------------------- machines

    pub fn machine_get(&self, machine_id: &str) -> Result<Option<MachineMapping>> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        conn.query_row(
            "SELECT machine_id, product_id, engagement_id, test_id, endpoint_id,
                    original_hostname, sanitised_hostname, os_platform, os_version,
                    last_inventory_snapshot_id, deactivated_at
             FROM machine_mapping WHERE machine_id = ?1 COLLATE NOCASE",
            params![machine_id],
            row_to_machine,
        )
        .optional()?
        .transpose()
    }

    pub fn machine_upsert(&self, m: &MachineMapping) -> Result<()> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        conn.execute(
            "INSERT INTO machine_mapping(
                machine_id, product_id, engagement_id, test_id, endpoint_id,
                original_hostname, sanitised_hostname, os_platform, os_version,
                last_inventory_snapshot_id, deactivated_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(machine_id) DO UPDATE SET
                product_id=?2, engagement_id=?3, test_id=?4, endpoint_id=?5,
                original_hostname=?6, sanitised_hostname=?7, os_platform=?8, os_version=?9,
                last_inventory_snapshot_id=?10, deactivated_at=?11, updated_at=?12",
            params![
                m.machine_id,
                m.product_id,
                m.engagement_id,
                m.test_id,
                m.endpoint_id,
                m.original_hostname,
                m.sanitised_hostname,
                m.os_platform,
                m.os_version,
                m.snapshot,
                m.deactivated_at.map(rfc3339_utc),
                rfc3339_utc(Utc::now())
            ],
        )?;
        Ok(())
    }

    pub fn machine_set_deactivated(
        &self,
        machine_id: &str,
        at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        conn.execute(
            "UPDATE machine_mapping SET deactivated_at = ?2, updated_at = ?3 WHERE machine_id = ?1",
            params![machine_id, at.map(rfc3339_utc), rfc3339_utc(Utc::now())],
        )?;
        Ok(())
    }

    /// §7.4 sweep candidates include already-inactive mappings so their managed
    /// descriptions can be reconciled after upgrades or interrupted runs.
    pub fn machines_outside_snapshot(&self, snapshot: &str) -> Result<Vec<MachineMapping>> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT machine_id, product_id, engagement_id, test_id, endpoint_id,
                    original_hostname, sanitised_hostname, os_platform, os_version,
                    last_inventory_snapshot_id, deactivated_at
             FROM machine_mapping
             WHERE last_inventory_snapshot_id IS NULL OR last_inventory_snapshot_id != ?1
             ORDER BY machine_id",
        )?;
        let rows = stmt.query_map(params![snapshot], row_to_machine)?;
        rows.map(|r| r.map_err(Into::into).and_then(|m| m))
            .collect()
    }

    /// Full mapping table in one query; callers key it by lowercased machine id
    /// for case-insensitive lookup (mirrors `machine_get` COLLATE NOCASE).
    /// Loaded once per run instead of one `machine_get` per event.
    pub fn machine_all(&self) -> Result<Vec<MachineMapping>> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT machine_id, product_id, engagement_id, test_id, endpoint_id,
                    original_hostname, sanitised_hostname, os_platform, os_version,
                    last_inventory_snapshot_id, deactivated_at
             FROM machine_mapping",
        )?;
        let rows = stmt.query_map([], row_to_machine)?;
        rows.map(|r| r.map_err(Into::into).and_then(|m| m))
            .collect()
    }

    // ----------------------------------------------------------- findings

    pub fn finding_get(&self, key: &str) -> Result<Option<FindingMapping>> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        conn.query_row(
            "SELECT finding_id, last_event_timestamp, last_event_id, last_event_status
             FROM finding_mapping WHERE occurrence_key = ?1",
            params![key],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()?
        .map(|(finding_id, ts, id, st)| {
            let last_event = match (ts, id, st) {
                (Some(t), Some(i), Some(s)) => Some((parse_stored(&t)?, i, s)),
                _ => None,
            };
            Ok(FindingMapping {
                finding_id,
                last_event,
            })
        })
        .transpose()
    }

    /// §5.6 step 1: drop a stale local ID mapping.
    pub fn finding_delete(&self, key: &str) -> Result<()> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        conn.execute(
            "DELETE FROM finding_mapping WHERE occurrence_key = ?1",
            params![key],
        )?;
        Ok(())
    }

    /// Eager mapping writes in one transaction per flush window (§6.6).
    /// Preserve existing IDs on None and leave event watermarks unchanged.
    pub fn finding_upsert_many(&self, entries: &[(String, Occurrence, Option<i64>)]) -> Result<()> {
        let mut conn = self.conn.lock().expect("state mutex poisoned");
        let tx = conn.transaction()?;
        for (key, occ, finding_id) in entries {
            tx.execute(
                "INSERT INTO finding_mapping(
                    occurrence_key, identity_version, machine_id,
                    software_vendor, software_name, software_version, cve_id, finding_id, updated_at)
                 VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(occurrence_key) DO UPDATE SET
                    finding_id = COALESCE(?7, finding_mapping.finding_id),
                    updated_at = ?8",
                params![key, occ.machine_id, occ.vendor, occ.name, occ.version, occ.cve, finding_id, rfc3339_utc(Utc::now())],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // -------------------------------------------------------------- runs

    /// Capture the persisted cursor atomically with the running-history record.
    pub fn run_insert(&self, run_id: &str, mode: &str, started_at: DateTime<Utc>) -> Result<()> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        conn.execute(
            "INSERT INTO sync_run(run_id, mode, started_at, outcome, cursor_before)
             VALUES (?1, ?2, ?3, 'running', (SELECT value FROM cursor_state WHERE name = 'delta'))",
            params![run_id, mode, rfc3339_utc(started_at)],
        )?;
        Ok(())
    }

    /// Finish history with the actual persisted cursor, even after a failed bootstrap.
    pub fn run_finish(
        &self,
        run_id: &str,
        outcome: &str,
        safe_error_code: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("state mutex poisoned");
        conn.execute(
            "UPDATE sync_run SET finished_at = ?2, outcome = ?3,
                cursor_after = (SELECT value FROM cursor_state WHERE name = 'delta'), safe_error_code = ?4
             WHERE run_id = ?1",
            params![
                run_id,
                rfc3339_utc(Utc::now()),
                outcome,
                safe_error_code
            ],
        )?;
        Ok(())
    }
}

fn staged_from_row(
    row: &rusqlite::Row,
) -> rusqlite::Result<std::result::Result<StagedEvent, SyncError>> {
    Ok((|| {
        let key = row.get(0)?;
        let ts: String = row.get(2)?;
        let id: String = row.get(3)?;
        let status: String = row.get(4)?;
        let status = Status::parse(&status)
            .ok_or_else(|| SyncError::Data("invalid staged event status".into()))?;
        let row_json: String = row.get(7)?;
        let vulnerability = serde_json::from_str(&row_json)
            .map_err(|_| SyncError::Data("invalid staged vulnerability".into()))?;
        Ok(StagedEvent {
            event: Event {
                key,
                ts: parse_stored(&ts)?,
                id,
                status,
                index: 0,
                rbac_group: row.get(5)?,
                comparison_hash: row.get(6)?,
            },
            row: vulnerability,
        })
    })())
}

fn row_to_machine(
    row: &rusqlite::Row,
) -> rusqlite::Result<std::result::Result<MachineMapping, SyncError>> {
    Ok((|| {
        let deactivated: Option<String> = row.get(10)?;
        Ok(MachineMapping {
            machine_id: row.get(0)?,
            product_id: row.get(1)?,
            engagement_id: row.get(2)?,
            test_id: row.get(3)?,
            endpoint_id: row.get::<_, Option<i64>>(4)?,
            original_hostname: row.get(5)?,
            sanitised_hostname: row.get(6)?,
            os_platform: row.get(7)?,
            os_version: row.get(8)?,
            snapshot: row.get(9)?,
            deactivated_at: parse_opt(deactivated)?,
        })
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn ts(h: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 7, 10, h, 0, 0).unwrap()
    }

    fn machine(
        id: &str,
        snapshot: Option<&str>,
        deactivated: Option<DateTime<Utc>>,
    ) -> MachineMapping {
        MachineMapping {
            machine_id: id.into(),
            product_id: 1,
            engagement_id: 2,
            test_id: 3,
            endpoint_id: Some(4),
            original_hostname: Some(format!("{id}.example")),
            sanitised_hostname: format!("{id}.example"),
            os_platform: Some("Windows11".into()),
            os_version: None,
            snapshot: snapshot.map(Into::into),
            deactivated_at: deactivated,
        }
    }

    fn wm(machine: &str, h: u32) -> Watermark {
        Watermark {
            occ: Occurrence {
                machine_id: machine.into(),
                vendor: None,
                name: Some("openssl".into()),
                version: None,
                cve: None,
            },
            tuple: (ts(h), format!("ev-{h}"), "New".into()),
        }
    }

    #[cfg(unix)]
    #[test]
    fn database_is_private_before_sqlite_initialization() {
        use std::os::unix::fs::PermissionsExt;

        let directory =
            std::env::temp_dir().join(format!("dxdds-state-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("state.sqlite");
        prepare_state_db(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "database must be private before SQLite opens it"
        );
        let state = State::open(&path).unwrap();
        state.run_insert("permission-test", "test", ts(1)).unwrap();
        for suffix in ["", "-wal", "-shm"] {
            let mut sibling = path.as_os_str().to_os_string();
            sibling.push(suffix);
            let sibling = PathBuf::from(sibling);
            if sibling.exists() {
                assert_eq!(
                    std::fs::metadata(sibling).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        drop(state);
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn staged_event(time: DateTime<Utc>, id: &str, name: &str) -> StagedEvent {
        let row = crate::test_support::vulnerability(serde_json::json!({
            "deviceId": "m1", "id": id, "softwareName": name,
            "eventTimestamp": event_timestamp(time), "status": "New"
        }));
        StagedEvent {
            event: row.event(0).unwrap(),
            row,
        }
    }

    #[test]
    fn staged_batches_preserve_precision_and_complete_time_groups() {
        let state = State::open_in_memory().unwrap();
        let first_time = ts(1) + chrono::Duration::nanoseconds(100);
        let mut events: Vec<_> = (0..255)
            .map(|index| {
                staged_event(
                    first_time + chrono::Duration::nanoseconds(index),
                    &index.to_string(),
                    "a",
                )
            })
            .collect();
        let group_time = ts(2) + chrono::Duration::nanoseconds(789);
        events.extend([
            staged_event(group_time, "duplicate-id", "a"),
            staged_event(group_time, "duplicate-id", "b"),
            staged_event(group_time, "last", "c"),
            staged_event(ts(3), "next", "a"),
        ]);
        events.reverse(); // Fetch order must not decide application order.
        state.delta_stage_page("run", &events).unwrap();
        let batch = state.delta_event_batch("run", "m1", None).unwrap();
        assert_eq!(
            batch.len(),
            258,
            "all equal-time events must stay in the batch"
        );
        assert_eq!(batch[0].event.ts, first_time);
        assert_eq!(batch.last().unwrap().event.ts, group_time);
        let next = state
            .delta_event_batch("run", "m1", Some(group_time))
            .unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].event.id, "next");
        assert!(state
            .delta_event_batch("run", "m1", Some(ts(3)))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn staged_commit_rolls_back_cursor_and_watermarks_on_failure() {
        let state = State::open_in_memory().unwrap();
        state.machine_upsert(&machine("m1", None, None)).unwrap();
        state
            .commit_delta(Some(ts(1)), ts(1), &[wm("m1", 1)])
            .unwrap();
        let key = wm("m1", 1).occ.key();
        state
            .delta_record_watermarks("run", &[wm("m1", 2), wm("missing", 2)])
            .unwrap();
        assert!(state
            .commit_staged_delta("run", Some(ts(2)), ts(2))
            .is_err());
        assert_eq!(state.get_cursor().unwrap(), Some(ts(1)));
        assert_eq!(
            state
                .finding_get(&key)
                .unwrap()
                .unwrap()
                .last_event
                .unwrap()
                .0,
            ts(1)
        );
        state.delta_stage_reset().unwrap();
        assert_eq!(state.get_cursor().unwrap(), Some(ts(1)));
    }

    #[test]
    fn staged_batch_limit_fails_without_cursor_progress() {
        let state = State::open_in_memory().unwrap();
        let events: Vec<_> = (0..=DELTA_BATCH_MAX_ROWS)
            .map(|index| staged_event(ts(1), &index.to_string(), "a"))
            .collect();
        state.delta_stage_page("run", &events).unwrap();
        assert!(state.delta_event_batch("run", "m1", None).is_err());
        assert!(state.get_cursor().unwrap().is_none());
    }

    #[test]
    fn version_two_database_upgrades_without_losing_mappings() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(V1).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
            INSERT INTO schema_version VALUES (2, '2026-01-01T00:00:00Z');
            INSERT INTO machine_mapping(machine_id, product_id, engagement_id, test_id,
                sanitised_hostname, updated_at) VALUES ('m1', 1, 2, 3, 'host', '2026-01-01T00:00:00Z');").unwrap();
        let state = State::init(conn).unwrap();
        assert_eq!(state.machine_get("m1").unwrap().unwrap().product_id, 1);
        state
            .delta_stage_page("run", &[staged_event(ts(1), "1", "openssl")])
            .unwrap();
        assert_eq!(state.delta_machines("run").unwrap(), ["m1"]);
        state.migrate().unwrap();
        assert_eq!(state.delta_machines("run").unwrap(), ["m1"]);
    }

    #[test]
    fn newer_schema_is_rejected_without_migrations_or_journal_changes() {
        let directory =
            std::env::temp_dir().join(format!("dxdds-future-schema-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("state.sqlite");
        let conn = Connection::open(&path).unwrap();
        let future_version = SCHEMA_VERSION + 1;
        conn.execute_batch(
            "CREATE TABLE schema_version(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
            CREATE TABLE future_data(value TEXT NOT NULL);
            INSERT INTO future_data VALUES ('keep me');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO schema_version VALUES (?1, '2026-01-01T00:00:00Z')",
            params![future_version],
        )
        .unwrap();
        drop(conn);
        let error = State::open(&path)
            .err()
            .expect("future schema must be rejected");
        assert!(
            error.to_string().contains("newer than supported"),
            "{error}"
        );
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            conn.query_row("SELECT value FROM future_data", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "keep me"
        );
        assert_eq!(
            conn.query_row("SELECT MAX(version) FROM schema_version", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            future_version
        );
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap(),
            "delete"
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'delta_event_stage'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        drop(conn);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn run_history_records_persisted_cursors_for_success_failure_and_bootstrap() {
        let state = State::open_in_memory().unwrap();
        let history = |run_id: &str| {
            let conn = state.conn.lock().unwrap();
            conn.query_row("SELECT cursor_before, cursor_after, outcome, safe_error_code, finished_at IS NOT NULL
                FROM sync_run WHERE run_id = ?1", params![run_id], |row| Ok((
                    row.get::<_, Option<String>>(0)?, row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?, row.get::<_, Option<String>>(3)?, row.get::<_, bool>(4)?,
                ))).unwrap()
        };
        state.run_insert("bootstrap", "test", ts(1)).unwrap();
        state.persist_initial_cursor(ts(1), ts(1)).unwrap();
        state
            .run_finish("bootstrap", "failed", Some("defender_api"))
            .unwrap();
        assert_eq!(
            history("bootstrap"),
            (
                None,
                Some(rfc3339_utc(ts(1))),
                "failed".into(),
                Some("defender_api".into()),
                true
            )
        );

        state.run_insert("success", "test", ts(2)).unwrap();
        state.commit_delta(Some(ts(2)), ts(2), &[]).unwrap();
        state.run_finish("success", "success", None).unwrap();
        assert_eq!(
            history("success"),
            (
                Some(rfc3339_utc(ts(1))),
                Some(rfc3339_utc(ts(2))),
                "success".into(),
                None,
                true
            )
        );

        state.run_insert("failed", "test", ts(3)).unwrap();
        state
            .run_finish("failed", "failed", Some("defectdojo_api"))
            .unwrap();
        assert_eq!(
            history("failed"),
            (
                Some(rfc3339_utc(ts(2))),
                Some(rfc3339_utc(ts(2))),
                "failed".into(),
                Some("defectdojo_api".into()),
                true
            )
        );
    }

    #[test]
    fn migrations_are_idempotent() {
        // oracle 59
        let s = State::open_in_memory().unwrap();
        s.migrate().unwrap();
        s.migrate().unwrap();
    }

    #[test]
    fn cursor_commit_and_watermarks_atomic() {
        // oracle 5, 19: watermark persisted even with no finding; poll time updates
        let s = State::open_in_memory().unwrap();
        s.machine_upsert(&machine("m1", Some("snap1"), None))
            .unwrap();
        assert!(s.get_cursor().unwrap().is_none());

        let w4 = wm("m1", 4);
        let key4 = w4.occ.key();
        s.commit_delta(Some(ts(5)), ts(6), &[w4]).unwrap();
        assert_eq!(s.get_cursor().unwrap(), Some(ts(5)));

        let f = s.finding_get(&key4).unwrap().unwrap();
        assert_eq!(f.finding_id, None);
        assert_eq!(f.last_event.as_ref().unwrap().1, "ev-4");

        // cursor None (empty delta) leaves value unchanged but updates poll time
        s.commit_delta(None, ts(7), &[]).unwrap();
        assert_eq!(s.get_cursor().unwrap(), Some(ts(5)));

        // watermark update does not clobber a stored finding id
        let occ = Occurrence {
            machine_id: "m1".into(),
            vendor: None,
            name: Some("openssl".into()),
            version: None,
            cve: None,
        };
        s.finding_upsert_many(&[(key4.clone(), occ, Some(4242))])
            .unwrap();
        s.commit_delta(Some(ts(8)), ts(8), &[wm("m1", 8)]).unwrap();
        let f = s.finding_get(&key4).unwrap().unwrap();
        assert_eq!(f.finding_id, Some(4242));
        assert_eq!(f.last_event.as_ref().unwrap().1, "ev-8");
    }

    #[test]
    fn batched_upsert_many_preserves_coalesce_semantics() {
        let s = State::open_in_memory().unwrap();
        let occ = |mid: &str| Occurrence {
            machine_id: mid.into(),
            vendor: None,
            name: Some("n".into()),
            version: None,
            cve: None,
        };
        s.machine_upsert(&machine("m1", Some("snap1"), None))
            .unwrap();
        let occ1 = occ("m1");
        s.finding_upsert_many(&[("k1".into(), occ1.clone(), Some(77))])
            .unwrap();
        assert_eq!(s.finding_get("k1").unwrap().unwrap().finding_id, Some(77));
        // A later batch with None must not clobber the stored id (COALESCE).
        s.finding_upsert_many(&[
            ("k1".into(), occ1.clone(), None),
            ("k2".into(), occ("m1"), Some(88)),
        ])
        .unwrap();
        assert_eq!(s.finding_get("k1").unwrap().unwrap().finding_id, Some(77));
        assert_eq!(s.finding_get("k2").unwrap().unwrap().finding_id, Some(88));
    }

    #[test]
    fn machine_all_returns_all_mappings() {
        use std::collections::HashMap;
        let s = State::open_in_memory().unwrap();
        s.machine_upsert(&machine("m1", Some("snap1"), None))
            .unwrap();
        s.machine_upsert(&machine("M2", Some("snap1"), None))
            .unwrap();
        let all = s.machine_all().unwrap();
        assert_eq!(all.len(), 2);
        // Lowercased keys give case-insensitive lookup (mirrors COLLATE NOCASE).
        let map: HashMap<String, _> = all
            .into_iter()
            .map(|m| (m.machine_id.to_lowercase(), m))
            .collect();
        assert!(map.contains_key("m1"));
        assert!(map.contains_key("m2"));
    }

    #[test]
    fn sweep_candidates() {
        let s = State::open_in_memory().unwrap();
        s.machine_upsert(&machine("m1", Some("snap1"), None))
            .unwrap();
        s.machine_upsert(&machine("m2", Some("snap2"), None))
            .unwrap();
        s.machine_upsert(&machine("m3", Some("old-snapshot"), Some(ts(1))))
            .unwrap();

        let stale = s.machines_outside_snapshot("snap1").unwrap();
        assert_eq!(stale.len(), 2);
        assert_eq!(stale[0].machine_id, "m2");
        assert_eq!(stale[1].machine_id, "m3"); // repair legacy inactive descriptions too
        assert_eq!(stale[1].deactivated_at, Some(ts(1)));
    }

    #[test]
    fn initial_cursor_never_overwritten() {
        let s = State::open_in_memory().unwrap();
        s.persist_initial_cursor(ts(3), ts(3)).unwrap();
        s.persist_initial_cursor(ts(1), ts(3)).unwrap();
        assert_eq!(s.get_cursor().unwrap(), Some(ts(3)));
    }
}
