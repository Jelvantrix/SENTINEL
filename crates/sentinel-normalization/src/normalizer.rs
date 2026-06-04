use crate::{NormalizationError, Result};
use chrono::{DateTime, Utc};
use sentinel_events::*;
use serde_json::Value;
use uuid::Uuid;

/// The normalization pipeline — transforms raw events from various sources
/// into the canonical SENTINEL event schema.
pub struct Normalizer;

impl Normalizer {
    pub fn new() -> Self {
        Self
    }

    /// Normalize a raw JSON event from any supported source type
    pub fn normalize(&self, raw: &Value, source_type: &SourceType) -> Result<NormalizedEvent> {
        match source_type {
            SourceType::Syslog => self.normalize_syslog(raw),
            SourceType::LinuxAudit => self.normalize_linux_audit(raw),
            SourceType::WindowsEvtx => self.normalize_windows_evtx(raw),
            SourceType::Zeek => self.normalize_zeek(raw),
            SourceType::Procfs => self.normalize_procfs(raw),
            SourceType::Manual => self.normalize_manual(raw),
        }
    }

    fn normalize_syslog(&self, raw: &Value) -> Result<NormalizedEvent> {
        let hostname = raw
            .get("hostname")
            .and_then(|v| v.as_str())
            .ok_or_else(|| NormalizationError::MissingField("hostname".into()))?;

        let message = raw.get("message").and_then(|v| v.as_str()).unwrap_or("");

        let timestamp = raw
            .get("timestamp")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);

        let (event_class, event_type) = classify_syslog_message(message);

        let host = HostInfo {
            hostname: hostname.to_string(),
            ip: raw.get("ip").and_then(|v| v.as_str()).map(String::from),
            asset_id: None,
            os: OsType::Linux,
        };

        let actor = ActorInfo {
            user: raw.get("user").and_then(|v| v.as_str()).map(String::from),
            uid: raw.get("uid").and_then(|v| v.as_u64()).map(|u| u as u32),
            ..Default::default()
        };

        let source = SourceInfo {
            source_type: SourceType::Syslog,
            name: raw
                .get("facility")
                .and_then(|v| v.as_str())
                .unwrap_or("syslog")
                .to_string(),
            raw_event_id: raw.get("id").and_then(|v| v.as_str()).map(String::from),
            parser_version: "1.0.0".to_string(),
            collection_host: hostname.to_string(),
        };

        Ok(NormalizedEvent::new(
            event_class,
            event_type,
            timestamp,
            host,
            actor,
            source,
        ))
    }

    fn normalize_linux_audit(&self, raw: &Value) -> Result<NormalizedEvent> {
        let hostname = raw
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        let audit_type = raw
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN");

        let timestamp = raw
            .get("timestamp")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);

        let (event_class, event_type) = match audit_type {
            "EXECVE" | "SYSCALL" => (EventClass::Process, EventType::ProcessStart),
            "OPEN" | "OPENAT" => (EventClass::File, EventType::FileRead),
            "CONNECT" => (EventClass::Network, EventType::NetworkConnect),
            "USER_AUTH" | "USER_LOGIN" => (EventClass::Identity, EventType::IdentityLogin),
            _ => (EventClass::System, EventType::ConfigChange),
        };

        let host = HostInfo {
            hostname: hostname.to_string(),
            ip: None,
            asset_id: None,
            os: OsType::Linux,
        };

        let actor = ActorInfo {
            user: raw.get("user").and_then(|v| v.as_str()).map(String::from),
            uid: raw.get("uid").and_then(|v| v.as_u64()).map(|u| u as u32),
            is_elevated: raw.get("uid").and_then(|v| v.as_u64()) == Some(0),
            ..Default::default()
        };

        let source = SourceInfo {
            source_type: SourceType::LinuxAudit,
            name: "auditd".to_string(),
            raw_event_id: raw.get("serial").and_then(|v| v.as_str()).map(String::from),
            parser_version: "1.0.0".to_string(),
            collection_host: hostname.to_string(),
        };

        let mut event =
            NormalizedEvent::new(event_class, event_type, timestamp, host, actor, source);

        if let Some(exe) = raw.get("exe").and_then(|v| v.as_str()) {
            event = event.with_process(ProcessInfo {
                pid: raw.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                ppid: raw.get("ppid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                process_id: Uuid::new_v4(),
                parent_process_id: None,
                executable: exe.to_string(),
                command_line: raw
                    .get("cmdline")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                working_directory: raw.get("cwd").and_then(|v| v.as_str()).map(String::from),
                start_time: Some(timestamp),
                file_hash_sha256: None,
                is_elevated: raw.get("uid").and_then(|v| v.as_u64()) == Some(0),
                ancestry_depth: 0,
            });
        }

        Ok(event)
    }

    fn normalize_windows_evtx(&self, raw: &Value) -> Result<NormalizedEvent> {
        let hostname = raw
            .get("Computer")
            .or_else(|| raw.get("hostname"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        let event_id = raw.get("EventID").and_then(|v| v.as_u64()).unwrap_or(0);

        let timestamp = raw
            .get("TimeCreated")
            .or_else(|| raw.get("timestamp"))
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);

        let (event_class, event_type) = match event_id {
            1 | 4688 => (EventClass::Process, EventType::ProcessStart),
            5 | 4689 => (EventClass::Process, EventType::ProcessStop),
            3 | 5156 => (EventClass::Network, EventType::NetworkConnect),
            11 | 4663 => (EventClass::File, EventType::FileCreate),
            4624 | 4625 => (EventClass::Identity, EventType::IdentityLogin),
            4634 => (EventClass::Identity, EventType::IdentityLogout),
            _ => (EventClass::System, EventType::ConfigChange),
        };

        let host = HostInfo {
            hostname: hostname.to_string(),
            ip: None,
            asset_id: None,
            os: OsType::Windows,
        };

        let actor = ActorInfo {
            user: raw.get("User").and_then(|v| v.as_str()).map(String::from),
            ..Default::default()
        };

        let source = SourceInfo {
            source_type: SourceType::WindowsEvtx,
            name: raw
                .get("Channel")
                .and_then(|v| v.as_str())
                .unwrap_or("Security")
                .to_string(),
            raw_event_id: Some(event_id.to_string()),
            parser_version: "1.0.0".to_string(),
            collection_host: hostname.to_string(),
        };

        Ok(NormalizedEvent::new(
            event_class,
            event_type,
            timestamp,
            host,
            actor,
            source,
        ))
    }

    fn normalize_zeek(&self, raw: &Value) -> Result<NormalizedEvent> {
        let timestamp = raw
            .get("ts")
            .and_then(|v| v.as_f64())
            .map(|ts| {
                DateTime::from_timestamp(ts as i64, ((ts.fract()) * 1_000_000_000.0) as u32)
                    .unwrap_or_else(Utc::now)
            })
            .unwrap_or_else(Utc::now);

        let host = HostInfo {
            hostname: raw
                .get("id.orig_h")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string(),
            ip: raw
                .get("id.orig_h")
                .and_then(|v| v.as_str())
                .map(String::from),
            asset_id: None,
            os: OsType::Unknown,
        };

        let source = SourceInfo {
            source_type: SourceType::Zeek,
            name: "zeek".to_string(),
            raw_event_id: raw.get("uid").and_then(|v| v.as_str()).map(String::from),
            parser_version: "1.0.0".to_string(),
            collection_host: "sensor".to_string(),
        };

        let network = NetworkInfo {
            src_ip: raw
                .get("id.orig_h")
                .and_then(|v| v.as_str())
                .unwrap_or("0.0.0.0")
                .to_string(),
            src_port: raw.get("id.orig_p").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
            dst_ip: raw
                .get("id.resp_h")
                .and_then(|v| v.as_str())
                .unwrap_or("0.0.0.0")
                .to_string(),
            dst_port: raw.get("id.resp_p").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
            protocol: Protocol::Tcp,
            direction: FlowDirection::Outbound,
            bytes_sent: raw.get("orig_bytes").and_then(|v| v.as_u64()),
            bytes_recv: raw.get("resp_bytes").and_then(|v| v.as_u64()),
            dns_hostname: raw.get("query").and_then(|v| v.as_str()).map(String::from),
            flow_state: FlowState::Snapshot,
        };

        Ok(NormalizedEvent::new(
            EventClass::Network,
            EventType::NetworkConnect,
            timestamp,
            host,
            ActorInfo::default(),
            source,
        )
        .with_network(network))
    }

    fn normalize_procfs(&self, raw: &Value) -> Result<NormalizedEvent> {
        let hostname = raw
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("localhost");

        let host = HostInfo {
            hostname: hostname.to_string(),
            ip: None,
            asset_id: None,
            os: OsType::Linux,
        };

        let source = SourceInfo {
            source_type: SourceType::Procfs,
            name: "procfs".to_string(),
            raw_event_id: None,
            parser_version: "1.0.0".to_string(),
            collection_host: hostname.to_string(),
        };

        let process = ProcessInfo {
            pid: raw.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            ppid: raw.get("ppid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            process_id: Uuid::new_v4(),
            parent_process_id: None,
            executable: raw
                .get("exe")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            command_line: raw
                .get("cmdline")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            working_directory: raw.get("cwd").and_then(|v| v.as_str()).map(String::from),
            start_time: None,
            file_hash_sha256: None,
            is_elevated: raw.get("uid").and_then(|v| v.as_u64()) == Some(0),
            ancestry_depth: 0,
        };

        Ok(NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            host,
            ActorInfo::default(),
            source,
        )
        .with_process(process))
    }

    fn normalize_manual(&self, raw: &Value) -> Result<NormalizedEvent> {
        let hostname = raw
            .get("host")
            .or_else(|| raw.get("hostname"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        let timestamp = raw
            .get("timestamp")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(Utc::now);

        let host = HostInfo {
            hostname: hostname.to_string(),
            ip: None,
            asset_id: None,
            os: OsType::Unknown,
        };

        let source = SourceInfo {
            source_type: SourceType::Manual,
            name: "manual-import".to_string(),
            raw_event_id: None,
            parser_version: "1.0.0".to_string(),
            collection_host: hostname.to_string(),
        };

        Ok(NormalizedEvent::new(
            EventClass::System,
            EventType::ConfigChange,
            timestamp,
            host,
            ActorInfo::default(),
            source,
        ))
    }
}

impl Default for Normalizer {
    fn default() -> Self {
        Self::new()
    }
}

fn classify_syslog_message(message: &str) -> (EventClass, EventType) {
    let lower = message.to_lowercase();
    if lower.contains("session opened")
        || lower.contains("accepted password")
        || lower.contains("accepted publickey")
    {
        (EventClass::Identity, EventType::IdentityLogin)
    } else if lower.contains("session closed") {
        (EventClass::Identity, EventType::IdentityLogout)
    } else if lower.contains("connection from") || lower.contains("connect") {
        (EventClass::Network, EventType::NetworkConnect)
    } else if lower.contains("exec") || lower.contains("command") {
        (EventClass::Process, EventType::ProcessStart)
    } else {
        (EventClass::System, EventType::ConfigChange)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_normalize_syslog() {
        let normalizer = Normalizer::new();
        let raw = json!({
            "hostname": "web-server-01",
            "timestamp": "2024-03-15T14:32:07Z",
            "message": "Accepted publickey for admin from 10.0.0.5",
            "facility": "auth",
            "user": "admin"
        });

        let event = normalizer.normalize(&raw, &SourceType::Syslog).unwrap();
        assert_eq!(event.host.hostname, "web-server-01");
        assert_eq!(event.event_class, EventClass::Identity);
        assert_eq!(event.event_type, EventType::IdentityLogin);
    }

    #[test]
    fn test_normalize_linux_audit() {
        let normalizer = Normalizer::new();
        let raw = json!({
            "type": "EXECVE",
            "hostname": "workstation-01",
            "timestamp": "2024-03-15T14:32:07Z",
            "pid": 1234,
            "ppid": 567,
            "uid": 0,
            "exe": "/usr/bin/curl",
            "cmdline": "curl -s https://example.com"
        });

        let event = normalizer.normalize(&raw, &SourceType::LinuxAudit).unwrap();
        assert_eq!(event.event_class, EventClass::Process);
        assert!(event.process.is_some());
        let proc = event.process.unwrap();
        assert_eq!(proc.executable, "/usr/bin/curl");
        assert!(proc.is_elevated);
    }

    #[test]
    fn test_normalize_windows_evtx() {
        let normalizer = Normalizer::new();
        let raw = json!({
            "EventID": 4688,
            "Computer": "DC-01",
            "TimeCreated": "2024-03-15T14:32:07Z",
            "User": "DOMAIN\\admin",
            "Channel": "Security"
        });

        let event = normalizer
            .normalize(&raw, &SourceType::WindowsEvtx)
            .unwrap();
        assert_eq!(event.event_class, EventClass::Process);
        assert_eq!(event.event_type, EventType::ProcessStart);
        assert_eq!(event.host.os, OsType::Windows);
    }
}
