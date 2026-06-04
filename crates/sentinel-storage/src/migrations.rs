use crate::error::{Result, StorageError};
use rusqlite::Connection;

/// Run all database migrations in order
pub fn run_all(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        );",
    )?;

    let current_version: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    if current_version < 1 {
        migration_001_initial(conn)?;
    }

    Ok(())
}

fn migration_001_initial(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        -- Core events table
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            event_class TEXT NOT NULL,
            event_type TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            host TEXT NOT NULL,
            event_data TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
        CREATE INDEX IF NOT EXISTS idx_events_class ON events(event_class);

        -- Assets table
        CREATE TABLE IF NOT EXISTS assets (
            asset_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            ip_addresses TEXT,
            os_type TEXT NOT NULL,
            os_version TEXT,
            trust_score INTEGER DEFAULT 80,
            criticality_tier INTEGER DEFAULT 3,
            is_internet_facing INTEGER DEFAULT 0,
            last_seen TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_assets_hostname ON assets(hostname);

        -- Identities table
        CREATE TABLE IF NOT EXISTS identities (
            identity_id TEXT PRIMARY KEY,
            principal_name TEXT NOT NULL,
            principal_type TEXT NOT NULL,
            privilege_groups TEXT,
            is_service_account INTEGER DEFAULT 0,
            is_privileged INTEGER DEFAULT 0,
            mfa_status INTEGER DEFAULT 0,
            risk_score REAL,
            last_authenticated TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_identities_name ON identities(principal_name);

        -- Cases table
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT,
            status TEXT NOT NULL DEFAULT 'open',
            severity INTEGER,
            created_by TEXT NOT NULL,
            assigned_to TEXT,
            opened_at TEXT NOT NULL,
            closed_at TEXT,
            tags TEXT
        );

        -- Alerts table
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity INTEGER NOT NULL,
            confidence REAL NOT NULL,
            explanation_chain TEXT,
            status TEXT NOT NULL DEFAULT 'new',
            case_id TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
        CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity DESC);

        -- Evidence table
        CREATE TABLE IF NOT EXISTS evidence (
            evidence_id TEXT PRIMARY KEY,
            artifact_type TEXT NOT NULL,
            hash_sha256 TEXT NOT NULL,
            hash_md5 TEXT,
            storage_location TEXT NOT NULL,
            collected_by TEXT NOT NULL,
            collected_at TEXT NOT NULL,
            is_immutable INTEGER DEFAULT 1,
            analyst_notes TEXT
        );

        -- Chain-of-custody (append-only, hash-linked)
        CREATE TABLE IF NOT EXISTS custody_chain (
            id TEXT PRIMARY KEY,
            evidence_id TEXT NOT NULL,
            action TEXT NOT NULL,
            performed_by TEXT NOT NULL,
            performed_at TEXT NOT NULL,
            FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id)
        );
        CREATE INDEX IF NOT EXISTS idx_custody_evidence ON custody_chain(evidence_id);

        -- Findings table
        CREATE TABLE IF NOT EXISTS findings (
            finding_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT,
            tactic TEXT,
            technique TEXT,
            severity INTEGER,
            status TEXT NOT NULL DEFAULT 'new',
            case_id TEXT,
            root_cause_hypothesis TEXT,
            impact_statement TEXT,
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        );

        -- Notes (analyst annotations)
        CREATE TABLE IF NOT EXISTS notes (
            note_id TEXT PRIMARY KEY,
            content TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            entity_type TEXT,
            entity_id TEXT,
            is_pinned INTEGER DEFAULT 0
        );

        -- Tags table
        CREATE TABLE IF NOT EXISTS tags (
            tag_id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            category TEXT,
            color TEXT,
            auto_generated INTEGER DEFAULT 0
        );

        -- Case-Events junction table
        CREATE TABLE IF NOT EXISTS case_events (
            case_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            PRIMARY KEY (case_id, event_id),
            FOREIGN KEY (case_id) REFERENCES cases(case_id),
            FOREIGN KEY (event_id) REFERENCES events(event_id)
        );

        -- Record migration version
        INSERT INTO schema_version (version) VALUES (1);
        ",
    )?;
    Ok(())
}
