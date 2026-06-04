//! Linux auditd integration — parses audit.log and reconstructs complete events.
//! Handles SYSCALL, EXECVE, PATH, SOCKADDR, USER_AUTH, and other audit event types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sentinel_events::*;
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

/// Audit event source configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuditSource {
    LogFile(PathBuf),
    Socket(PathBuf),
    Both { socket: PathBuf, log: PathBuf },
}

impl Default for AuditSource {
    fn default() -> Self {
        AuditSource::LogFile(PathBuf::from("/var/log/audit/audit.log"))
    }
}

/// Parsed audit event type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditEventType {
    Syscall,
    Execve,
    Path,
    Sockaddr,
    Cwd,
    Proctitle,
    UserAuth,
    UserLogin,
    UserLogout,
    UserRoleChange,
    AddUser,
    DelUser,
    AddGroup,
    DelGroup,
    Avc,
    Unknown(String),
}

/// A single parsed audit record (one line from audit.log).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub record_type: AuditEventType,
    pub serial: u64,
    pub timestamp: DateTime<Utc>,
    pub fields: HashMap<String, String>,
}

/// A reconstructed audit event (multiple records correlated by serial number).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconstructedAuditEvent {
    pub event_id: Uuid,
    pub serial: u64,
    pub timestamp: DateTime<Utc>,
    pub syscall: Option<String>,
    pub executable: Option<String>,
    pub command_line: Option<String>,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub euid: Option<u32>,
    pub working_dir: Option<String>,
    pub paths: Vec<String>,
    pub socket_addr: Option<String>,
    pub success: Option<bool>,
    pub exit_code: Option<i32>,
    pub proctitle: Option<String>,
    pub subject: Option<String>,
    pub records: Vec<AuditRecord>,
}

/// Parser for audit log lines.
pub struct AuditParser {
    pending: HashMap<u64, Vec<AuditRecord>>,
}

impl AuditParser {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }

    /// Parse a single audit log line.
    pub fn parse_line(&self, line: &str) -> Option<AuditRecord> {
        // Format: type=SYSCALL msg=audit(1642000000.123:456): field=value field=value...
        let type_start = line.find("type=")?;
        let type_end = line[type_start..].find(' ').unwrap_or(line.len() - type_start);
        let record_type_str = &line[type_start + 5..type_start + type_end];

        let msg_start = line.find("msg=audit(")?;
        let msg_content = &line[msg_start + 10..];
        let colon_pos = msg_content.find(':')?;
        let paren_pos = msg_content.find(')')?;

        let timestamp_str = &msg_content[..colon_pos];
        let serial_str = &msg_content[colon_pos + 1..paren_pos];

        let timestamp_f: f64 = timestamp_str.parse().ok()?;
        let secs = timestamp_f as i64;
        let nsecs = ((timestamp_f - secs as f64) * 1_000_000_000.0) as u32;
        let timestamp = DateTime::from_timestamp(secs, nsecs)?;

        let serial: u64 = serial_str.parse().ok()?;

        let fields_str = if paren_pos + 3 < msg_content.len() {
            &msg_content[paren_pos + 3..]
        } else {
            ""
        };

        let mut fields = HashMap::new();
        for part in fields_str.split(' ') {
            if let Some(eq_pos) = part.find('=') {
                let key = part[..eq_pos].to_string();
                let value = part[eq_pos + 1..].trim_matches('"').to_string();
                fields.insert(key, value);
            }
        }

        let record_type = match record_type_str {
            "SYSCALL" => AuditEventType::Syscall,
            "EXECVE" => AuditEventType::Execve,
            "PATH" => AuditEventType::Path,
            "SOCKADDR" => AuditEventType::Sockaddr,
            "CWD" => AuditEventType::Cwd,
            "PROCTITLE" => AuditEventType::Proctitle,
            "USER_AUTH" => AuditEventType::UserAuth,
            "USER_LOGIN" => AuditEventType::UserLogin,
            "USER_LOGOUT" => AuditEventType::UserLogout,
            "USER_ROLE_CHANGE" => AuditEventType::UserRoleChange,
            "ADD_USER" => AuditEventType::AddUser,
            "DEL_USER" => AuditEventType::DelUser,
            "ADD_GROUP" => AuditEventType::AddGroup,
            "DEL_GROUP" => AuditEventType::DelGroup,
            "AVC" => AuditEventType::Avc,
            other => AuditEventType::Unknown(other.to_string()),
        };

        Some(AuditRecord {
            record_type,
            serial,
            timestamp,
            fields,
        })
    }

    /// Feed a record and potentially get a reconstructed event.
    pub fn feed_record(&mut self, record: AuditRecord) -> Option<ReconstructedAuditEvent> {
        let serial = record.serial;
        let entry = self.pending.entry(serial).or_default();
        entry.push(record);

        // Check if we have a complete set (SYSCALL + supporting records)
        let has_syscall = entry.iter().any(|r| r.record_type == AuditEventType::Syscall);
        let has_execve = entry.iter().any(|r| r.record_type == AuditEventType::Execve);

        // Reconstruct when we have SYSCALL + EXECVE, or after accumulating enough records
        if has_syscall && (has_execve || entry.len() >= 3) {
            let records = self.pending.remove(&serial)?;
            Some(reconstruct_event(serial, records))
        } else {
            None
        }
    }

    /// Flush any pending partial events.
    pub fn flush(&mut self) -> Vec<ReconstructedAuditEvent> {
        let serials: Vec<u64> = self.pending.keys().copied().collect();
        let mut events = Vec::new();
        for serial in serials {
            if let Some(records) = self.pending.remove(&serial) {
                events.push(reconstruct_event(serial, records));
            }
        }
        events
    }
}

impl Default for AuditParser {
    fn default() -> Self {
        Self::new()
    }
}

fn reconstruct_event(serial: u64, records: Vec<AuditRecord>) -> ReconstructedAuditEvent {
    let timestamp = records.first().map(|r| r.timestamp).unwrap_or_else(Utc::now);
    let mut event = ReconstructedAuditEvent {
        event_id: Uuid::new_v4(),
        serial,
        timestamp,
        syscall: None,
        executable: None,
        command_line: None,
        pid: None,
        ppid: None,
        uid: None,
        gid: None,
        euid: None,
        working_dir: None,
        paths: Vec::new(),
        socket_addr: None,
        success: None,
        exit_code: None,
        proctitle: None,
        subject: None,
        records: records.clone(),
    };

    for record in &records {
        match &record.record_type {
            AuditEventType::Syscall => {
                event.syscall = record.fields.get("syscall").cloned();
                event.pid = record.fields.get("pid").and_then(|s| s.parse().ok());
                event.ppid = record.fields.get("ppid").and_then(|s| s.parse().ok());
                event.uid = record.fields.get("uid").and_then(|s| s.parse().ok());
                event.gid = record.fields.get("gid").and_then(|s| s.parse().ok());
                event.euid = record.fields.get("euid").and_then(|s| s.parse().ok());
                event.executable = record.fields.get("exe").cloned();
                event.success = record.fields.get("success").map(|s| s == "yes");
                event.exit_code = record.fields.get("exit").and_then(|s| s.parse().ok());
                event.subject = record.fields.get("subj").cloned();
            }
            AuditEventType::Execve => {
                // Reconstruct command line from a0, a1, a2... fields
                let mut args = Vec::new();
                for i in 0..100 {
                    let key = format!("a{}", i);
                    if let Some(arg) = record.fields.get(&key) {
                        args.push(decode_hex_string(arg));
                    } else {
                        break;
                    }
                }
                if !args.is_empty() {
                    event.command_line = Some(args.join(" "));
                }
            }
            AuditEventType::Path => {
                if let Some(name) = record.fields.get("name") {
                    event.paths.push(name.clone());
                }
            }
            AuditEventType::Cwd => {
                event.working_dir = record.fields.get("cwd").cloned();
            }
            AuditEventType::Sockaddr => {
                event.socket_addr = record.fields.get("saddr").cloned();
            }
            AuditEventType::Proctitle => {
                event.proctitle = record.fields.get("proctitle").map(|s| decode_hex_string(s));
            }
            _ => {}
        }
    }

    event
}

fn decode_hex_string(s: &str) -> String {
    // If it looks like hex (all hex chars, even length), decode it
    if s.len() % 2 == 0 && s.chars().all(|c| c.is_ascii_hexdigit()) && s.len() > 2 {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
            .collect();
        String::from_utf8(bytes).unwrap_or_else(|_| s.to_string())
    } else {
        s.to_string()
    }
}

/// Map syscall numbers to SENTINEL event types.
pub fn syscall_to_event_type(syscall: &str) -> &str {
    match syscall {
        "59" | "execve" => "process.start",
        "2" | "open" | "257" | "openat" => "file.open",
        "87" | "unlink" | "263" | "unlinkat" => "file.delete",
        "82" | "rename" | "264" | "renameat" => "file.rename",
        "90" | "chmod" | "268" | "fchmodat" => "file.chmod",
        "42" | "connect" => "network.connect",
        "49" | "bind" => "network.bind",
        "43" | "accept" => "network.accept",
        "62" | "kill" => "process.signal",
        "101" | "ptrace" => "process.ptrace",
        _ => "system.syscall",
    }
}

/// Convert a reconstructed audit event to a NormalizedEvent.
pub fn audit_event_to_normalized(event: &ReconstructedAuditEvent) -> NormalizedEvent {
    let et_str = event
        .syscall
        .as_deref()
        .map(syscall_to_event_type)
        .unwrap_or("system.audit");

    let (event_class, event_type) = match et_str {
        "process.start" => (EventClass::Process, EventType::ProcessStart),
        "file.delete" => (EventClass::File, EventType::FileDelete),
        "file.rename" => (EventClass::File, EventType::FileRename),
        "file.chmod" => (EventClass::File, EventType::FileChmod),
        "file.open" => (EventClass::File, EventType::FileRead),
        "network.connect" => (EventClass::Network, EventType::NetworkConnect),
        "network.bind" | "network.accept" => (EventClass::Network, EventType::NetworkListen),
        "process.signal" | "process.ptrace" => (EventClass::Process, EventType::ProcessStop),
        _ => (EventClass::System, EventType::ConfigChange),
    };

    let host = HostInfo {
        hostname: "localhost".to_string(),
        ip: None,
        asset_id: None,
        os: OsType::Linux,
    };

    let actor = ActorInfo {
        user: event.executable.as_ref().and_then(|e| e.rsplit('/').next().map(|s| s.to_string())),
        uid: event.uid,
        ..Default::default()
    };

    let source = SourceInfo {
        source_type: SourceType::LinuxAudit,
        name: "auditd".to_string(),
        raw_event_id: Some(event.serial.to_string()),
        parser_version: "1.0.0".to_string(),
        collection_host: "localhost".to_string(),
    };

    let mut normalized = NormalizedEvent::new(event_class, event_type, event.timestamp, host, actor, source);

    if let (Some(pid), Some(ppid)) = (event.pid, event.ppid) {
        normalized = normalized.with_process(ProcessInfo {
            pid,
            ppid,
            process_id: event.event_id,
            parent_process_id: None,
            executable: event.executable.clone().unwrap_or_default(),
            command_line: event.command_line.clone().unwrap_or_default(),
            working_directory: event.working_dir.clone(),
            start_time: Some(event.timestamp),
            file_hash_sha256: None,
            is_elevated: event.euid == Some(0),
            ancestry_depth: 0,
        });
    }

    if !event.paths.is_empty() {
        normalized = normalized.with_file(FileInfo {
            path: event.paths.first().cloned().unwrap_or_default(),
            operation: FileOperation::Read,
            hash_sha256: None,
            size_bytes: None,
            is_executable: false,
        });
    }

    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_audit_line() {
        let parser = AuditParser::new();
        let line = r#"type=SYSCALL msg=audit(1642000000.123:456): arch=c000003e syscall=59 success=yes exit=0 pid=1234 ppid=1000 uid=1000 gid=1000 euid=1000 exe="/usr/bin/bash""#;
        let record = parser.parse_line(line);
        assert!(record.is_some());
        let record = record.unwrap();
        assert_eq!(record.record_type, AuditEventType::Syscall);
        assert_eq!(record.serial, 456);
        assert_eq!(record.fields.get("pid"), Some(&"1234".to_string()));
        assert_eq!(
            record.fields.get("exe"),
            Some(&"/usr/bin/bash".to_string())
        );
    }

    #[test]
    fn test_reconstruct_event() {
        let mut parser = AuditParser::new();

        let syscall = AuditRecord {
            record_type: AuditEventType::Syscall,
            serial: 100,
            timestamp: Utc::now(),
            fields: HashMap::from([
                ("syscall".to_string(), "59".to_string()),
                ("pid".to_string(), "1234".to_string()),
                ("ppid".to_string(), "1000".to_string()),
                ("uid".to_string(), "1000".to_string()),
                ("exe".to_string(), "/usr/bin/curl".to_string()),
                ("success".to_string(), "yes".to_string()),
            ]),
        };

        let execve = AuditRecord {
            record_type: AuditEventType::Execve,
            serial: 100,
            timestamp: Utc::now(),
            fields: HashMap::from([
                ("a0".to_string(), "curl".to_string()),
                ("a1".to_string(), "-s".to_string()),
                ("a2".to_string(), "https://example.com".to_string()),
            ]),
        };

        assert!(parser.feed_record(syscall).is_none());
        let event = parser.feed_record(execve);
        assert!(event.is_some());
        let event = event.unwrap();
        assert_eq!(event.pid, Some(1234));
        assert_eq!(event.executable, Some("/usr/bin/curl".to_string()));
        assert_eq!(
            event.command_line,
            Some("curl -s https://example.com".to_string())
        );
    }

    #[test]
    fn test_syscall_to_event_type() {
        assert_eq!(syscall_to_event_type("execve"), "process.start");
        assert_eq!(syscall_to_event_type("connect"), "network.connect");
        assert_eq!(syscall_to_event_type("unlink"), "file.delete");
    }

    #[test]
    fn test_decode_hex_string() {
        assert_eq!(decode_hex_string("68656C6C6F"), "hello");
        assert_eq!(decode_hex_string("normal_text"), "normal_text");
    }

    #[test]
    fn test_audit_event_to_normalized() {
        let event = ReconstructedAuditEvent {
            event_id: Uuid::new_v4(),
            serial: 100,
            timestamp: Utc::now(),
            syscall: Some("59".to_string()),
            executable: Some("/usr/bin/bash".to_string()),
            command_line: Some("bash -i".to_string()),
            pid: Some(1234),
            ppid: Some(1000),
            uid: Some(1000),
            gid: Some(1000),
            euid: Some(1000),
            working_dir: Some("/home/user".to_string()),
            paths: vec!["/usr/bin/bash".to_string()],
            socket_addr: None,
            success: Some(true),
            exit_code: Some(0),
            proctitle: None,
            subject: None,
            records: Vec::new(),
        };

        let normalized = audit_event_to_normalized(&event);
        assert_eq!(normalized.event_type, EventType::ProcessStart);
        assert_eq!(normalized.event_class, EventClass::Process);
    }
}
