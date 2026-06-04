use crate::error::{Result, StorageError};
use crate::migrations;
use rusqlite::{params, Connection};
use sentinel_events::NormalizedEvent;
use std::path::Path;
use uuid::Uuid;

/// SQLite-backed persistent storage for SENTINEL.
/// Handles metadata, indexes, events, cases, and evidence references.
pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    /// Open or create a SQLite database at the given path
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        let mut store = Self { conn };
        store.run_migrations()?;
        Ok(store)
    }

    /// Create an in-memory database (for testing)
    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        let mut store = Self { conn };
        store.run_migrations()?;
        Ok(store)
    }

    fn run_migrations(&mut self) -> Result<()> {
        migrations::run_all(&self.conn)
    }

    /// Store a normalized event
    pub fn insert_event(&self, event: &NormalizedEvent) -> Result<()> {
        let json = serde_json::to_string(event)?;
        self.conn.execute(
            "INSERT INTO events (event_id, event_class, event_type, timestamp, host, event_data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                event.event_id.to_string(),
                serde_json::to_string(&event.event_class)?,
                serde_json::to_string(&event.event_type)?,
                event.timestamp.to_rfc3339(),
                event.host.hostname,
                json,
            ],
        )?;
        Ok(())
    }

    /// Retrieve an event by ID
    pub fn get_event(&self, event_id: &Uuid) -> Result<NormalizedEvent> {
        let json: String = self
            .conn
            .query_row(
                "SELECT event_data FROM events WHERE event_id = ?1",
                params![event_id.to_string()],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::NotFound(format!("Event {event_id}")))?;

        let event: NormalizedEvent = serde_json::from_str(&json)?;
        Ok(event)
    }

    /// Query events by time range
    pub fn query_events_by_time(
        &self,
        start: &str,
        end: &str,
        limit: usize,
    ) -> Result<Vec<NormalizedEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT event_data FROM events
             WHERE timestamp >= ?1 AND timestamp <= ?2
             ORDER BY timestamp ASC
             LIMIT ?3",
        )?;

        let events = stmt
            .query_map(params![start, end, limit as i64], |row| {
                let json: String = row.get(0)?;
                Ok(json)
            })?
            .filter_map(|r| r.ok())
            .filter_map(|json| serde_json::from_str(&json).ok())
            .collect();

        Ok(events)
    }

    /// Query events by host
    pub fn query_events_by_host(
        &self,
        hostname: &str,
        limit: usize,
    ) -> Result<Vec<NormalizedEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT event_data FROM events
             WHERE host = ?1
             ORDER BY timestamp DESC
             LIMIT ?2",
        )?;

        let events = stmt
            .query_map(params![hostname, limit as i64], |row| {
                let json: String = row.get(0)?;
                Ok(json)
            })?
            .filter_map(|r| r.ok())
            .filter_map(|json| serde_json::from_str(&json).ok())
            .collect();

        Ok(events)
    }

    /// Get total event count
    pub fn event_count(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
        Ok(count as u64)
    }

    /// Store evidence metadata
    pub fn insert_evidence(
        &self,
        evidence_id: &Uuid,
        artifact_type: &str,
        hash_sha256: &str,
        storage_location: &str,
        collected_by: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO evidence (evidence_id, artifact_type, hash_sha256, storage_location, collected_by, collected_at)
             VALUES (?1, ?2, ?3, ?4, ?5, datetime('now'))",
            params![
                evidence_id.to_string(),
                artifact_type,
                hash_sha256,
                storage_location,
                collected_by,
            ],
        )?;
        Ok(())
    }

    /// Append chain-of-custody entry
    pub fn append_custody_entry(
        &self,
        evidence_id: &Uuid,
        action: &str,
        performed_by: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO custody_chain (id, evidence_id, action, performed_by, performed_at)
             VALUES (?1, ?2, ?3, ?4, datetime('now'))",
            params![
                Uuid::new_v4().to_string(),
                evidence_id.to_string(),
                action,
                performed_by,
            ],
        )?;
        Ok(())
    }

    /// Create a case (UUID version)
    pub fn create_case(
        &self,
        case_id: &Uuid,
        title: &str,
        description: &str,
        created_by: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO cases (case_id, title, description, status, created_by, opened_at)
             VALUES (?1, ?2, ?3, 'open', ?4, datetime('now'))",
            params![case_id.to_string(), title, description, created_by,],
        )?;
        Ok(())
    }

    /// Create a case (string ID version for IPC bridge)
    pub fn create_case_str(
        &self,
        case_id: &str,
        title: &str,
        description: &str,
        created_by: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO cases (case_id, title, description, status, created_by, opened_at)
             VALUES (?1, ?2, ?3, 'open', ?4, datetime('now'))",
            params![case_id, title, description, created_by,],
        )?;
        Ok(())
    }

    /// Query all cases
    pub fn query_cases(&self) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT case_id, title, description, status, severity, created_by, assigned_to, opened_at, closed_at, tags
             FROM cases ORDER BY opened_at DESC",
        )?;

        let cases = stmt
            .query_map([], |row| {
                let case_id: String = row.get(0)?;
                let title: String = row.get(1)?;
                let description: String = row.get(2).unwrap_or_default();
                let status: String = row.get(3)?;
                let severity: i64 = row.get(4).unwrap_or(5);
                let created_by: String = row.get(5).unwrap_or_default();
                let assigned_to: Option<String> = row.get(6).unwrap_or(None);
                let opened_at: String = row.get(7).unwrap_or_default();
                let closed_at: Option<String> = row.get(8).unwrap_or(None);
                let tags: String = row.get(9).unwrap_or_default();

                Ok(serde_json::json!({
                    "case_id": case_id,
                    "title": title,
                    "description": description,
                    "status": status,
                    "severity": severity,
                    "created_by": created_by,
                    "assigned_to": assigned_to,
                    "opened_at": opened_at,
                    "closed_at": closed_at,
                    "tags": if tags.is_empty() { vec![] } else { tags.split(',').map(String::from).collect::<Vec<_>>() },
                    "linked_events": Vec::<String>::new(),
                    "linked_evidence": Vec::<String>::new(),
                    "notes": Vec::<serde_json::Value>::new(),
                }))
            })?
            .filter_map(|r| r.ok())
            .collect();

        Ok(cases)
    }

    /// Link an event to a case
    pub fn link_event_to_case(&self, case_id: &str, event_id: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO case_events (case_id, event_id) VALUES (?1, ?2)",
            params![case_id, event_id],
        )?;
        Ok(())
    }

    /// Query all alerts
    pub fn query_alerts(&self) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT alert_id, rule_id, rule_name, severity, confidence, explanation_chain, status, case_id, created_at
             FROM alerts ORDER BY created_at DESC",
        )?;

        let alerts = stmt
            .query_map([], |row| {
                let alert_id: String = row.get(0)?;
                let rule_id: String = row.get(1)?;
                let rule_name: String = row.get(2)?;
                let severity: i64 = row.get(3)?;
                let confidence: f64 = row.get(4).unwrap_or(1.0);
                let explanation_chain: String = row.get(5).unwrap_or_default();
                let status: String = row.get(6)?;
                let case_id: Option<String> = row.get(7).unwrap_or(None);
                let created_at: String = row.get(8).unwrap_or_default();

                Ok(serde_json::json!({
                    "alert_id": alert_id,
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "severity": severity,
                    "confidence": confidence,
                    "explanation_chain": explanation_chain,
                    "status": status,
                    "case_id": case_id,
                    "created_at": created_at,
                    "event_ids": Vec::<String>::new(),
                }))
            })?
            .filter_map(|r| r.ok())
            .collect();

        Ok(alerts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinel_events::*;

    fn make_test_event() -> NormalizedEvent {
        NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            HostInfo {
                hostname: "test-host".to_string(),
                ip: None,
                asset_id: None,
                os: OsType::Linux,
            },
            ActorInfo::default(),
            SourceInfo {
                source_type: SourceType::LinuxAudit,
                name: "test".to_string(),
                raw_event_id: None,
                parser_version: "1.0.0".to_string(),
                collection_host: "test".to_string(),
            },
        )
    }

    #[test]
    fn test_sqlite_store_insert_and_get() {
        let store = SqliteStore::in_memory().unwrap();
        let event = make_test_event();
        let event_id = event.event_id;

        store.insert_event(&event).unwrap();

        let retrieved = store.get_event(&event_id).unwrap();
        assert_eq!(retrieved.event_id, event_id);
        assert_eq!(retrieved.host.hostname, "test-host");
    }

    #[test]
    fn test_sqlite_event_count() {
        let store = SqliteStore::in_memory().unwrap();
        assert_eq!(store.event_count().unwrap(), 0);

        store.insert_event(&make_test_event()).unwrap();
        store.insert_event(&make_test_event()).unwrap();

        assert_eq!(store.event_count().unwrap(), 2);
    }

    #[test]
    fn test_sqlite_evidence_and_custody() {
        let store = SqliteStore::in_memory().unwrap();
        let eid = Uuid::new_v4();

        store
            .insert_evidence(&eid, "file", "abc123sha", "/vault/file1", "analyst1")
            .unwrap();

        store
            .append_custody_entry(&eid, "created", "analyst1")
            .unwrap();

        store
            .append_custody_entry(&eid, "reviewed", "analyst2")
            .unwrap();
    }

    #[test]
    fn test_sqlite_create_case() {
        let store = SqliteStore::in_memory().unwrap();
        let case_id = Uuid::new_v4();
        store
            .create_case(
                &case_id,
                "Test Incident",
                "Testing case creation",
                "analyst1",
            )
            .unwrap();
    }
}
