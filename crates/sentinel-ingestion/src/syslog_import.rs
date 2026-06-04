use crate::ingestor::RawEvent;
use crate::{IngestionError, Result};
use sentinel_events::SourceType;
use serde_json::{json, Value};
use std::path::Path;
use tracing::info;

/// Syslog file importer — parses RFC3164 and RFC5424 format syslog lines.
pub struct SyslogImporter;

impl SyslogImporter {
    pub fn new() -> Self {
        Self
    }

    /// Import a syslog file
    pub async fn import_file(&self, path: &Path) -> Result<Vec<RawEvent>> {
        let content = tokio::fs::read_to_string(path)
            .await
            .map_err(IngestionError::Io)?;

        let events = self.import_string(&content, Some(path.to_string_lossy().to_string()));
        info!("Imported {} syslog events from {:?}", events.len(), path);
        Ok(events)
    }

    /// Import syslog data from a string
    pub fn import_string(&self, data: &str, source_path: Option<String>) -> Vec<RawEvent> {
        let mut events = Vec::new();

        for line in data.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            let parsed = self.parse_syslog_line(line);
            events.push(RawEvent {
                source_type: SourceType::Syslog,
                data: parsed,
                source_path: source_path.clone(),
            });
        }

        events
    }

    fn parse_syslog_line(&self, line: &str) -> Value {
        // Try RFC5424 first: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID MSG
        if let Some(parsed) = self.try_rfc5424(line) {
            return parsed;
        }

        // Fall back to RFC3164: <PRI>TIMESTAMP HOSTNAME TAG: MSG
        if let Some(parsed) = self.try_rfc3164(line) {
            return parsed;
        }

        // Last resort: raw line
        json!({
            "raw": line,
            "format": "unknown"
        })
    }

    fn try_rfc5424(&self, line: &str) -> Option<Value> {
        // <PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP MSG
        if !line.starts_with('<') {
            return None;
        }

        let pri_end = line.find('>')?;
        let pri: u32 = line[1..pri_end].parse().ok()?;
        let rest = &line[pri_end + 1..];

        // Check for version number (RFC5424 indicator)
        if !rest.starts_with('1') {
            return None;
        }

        let parts: Vec<&str> = rest.splitn(7, ' ').collect();
        if parts.len() < 7 {
            return None;
        }

        let facility = pri / 8;
        let severity = pri % 8;

        Some(json!({
            "format": "rfc5424",
            "priority": pri,
            "facility": facility,
            "severity": severity,
            "version": parts[0],
            "timestamp": parts[1],
            "hostname": parts[2],
            "app_name": parts[3],
            "proc_id": parts[4],
            "msg_id": parts[5],
            "message": parts[6]
        }))
    }

    fn try_rfc3164(&self, line: &str) -> Option<Value> {
        if !line.starts_with('<') {
            // Some syslog lines don't have PRI
            return self.try_bsd_format(line);
        }

        let pri_end = line.find('>')?;
        let pri: u32 = line[1..pri_end].parse().ok()?;
        let rest = &line[pri_end + 1..];

        let facility = pri / 8;
        let severity = pri % 8;

        // RFC3164: TIMESTAMP HOSTNAME TAG: MSG
        // Timestamp is typically: "Mon DD HH:MM:SS"
        let parts: Vec<&str> = rest.splitn(4, ' ').collect();
        if parts.len() < 4 {
            return Some(json!({
                "format": "rfc3164",
                "priority": pri,
                "facility": facility,
                "severity": severity,
                "message": rest
            }));
        }

        let timestamp = format!("{} {} {}", parts[0], parts[1], parts[2]);
        let remainder = parts[3];

        let (hostname, message) = if let Some(space_idx) = remainder.find(' ') {
            (&remainder[..space_idx], &remainder[space_idx + 1..])
        } else {
            (remainder, "")
        };

        // Extract tag from message (tag: message or tag[pid]: message)
        let (tag, msg) = if let Some(colon_idx) = message.find(':') {
            (&message[..colon_idx], message[colon_idx + 1..].trim())
        } else {
            ("", message)
        };

        Some(json!({
            "format": "rfc3164",
            "priority": pri,
            "facility": facility,
            "severity": severity,
            "timestamp": timestamp,
            "hostname": hostname,
            "tag": tag,
            "message": msg
        }))
    }

    fn try_bsd_format(&self, line: &str) -> Option<Value> {
        // BSD format without PRI: "Mon DD HH:MM:SS hostname tag: message"
        let parts: Vec<&str> = line.splitn(5, ' ').collect();
        if parts.len() >= 5 {
            let timestamp = format!("{} {} {}", parts[0], parts[1], parts[2]);
            let hostname = parts[3];
            let message = parts[4];

            Some(json!({
                "format": "bsd",
                "timestamp": timestamp,
                "hostname": hostname,
                "message": message
            }))
        } else {
            None
        }
    }
}

impl Default for SyslogImporter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc3164_parsing() {
        let line = "<34>Jan 15 10:30:00 myhost sshd[1234]: Accepted publickey for admin";
        let importer = SyslogImporter::new();
        let events = importer.import_string(line, None);

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["hostname"], "myhost");
        assert_eq!(events[0].data["format"], "rfc3164");
    }

    #[test]
    fn test_rfc5424_parsing() {
        let line = "<165>1 2024-01-15T10:30:00Z myhost myapp 1234 ID47 - BOM test message";
        let importer = SyslogImporter::new();
        let events = importer.import_string(line, None);

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["format"], "rfc5424");
        assert_eq!(events[0].data["hostname"], "myhost");
        assert_eq!(events[0].data["app_name"], "myapp");
    }

    #[test]
    fn test_multi_line_syslog() {
        let data = "<34>Jan 15 10:30:00 host1 sshd: login\n\
                    <34>Jan 15 10:30:01 host2 nginx: request\n\
                    <34>Jan 15 10:30:02 host1 kernel: OOM";
        let importer = SyslogImporter::new();
        let events = importer.import_string(data, None);
        assert_eq!(events.len(), 3);
    }
}
