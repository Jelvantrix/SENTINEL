//! RFC 5424/3164 syslog server — receive, parse, normalize.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyslogServerConfig {
    pub listen_addr: SocketAddr,
    pub protocol: SyslogProtocol,
    pub max_message_size: usize,
    pub tls_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SyslogProtocol { Udp, Tcp, Both }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyslogMessage {
    pub facility: u8,
    pub severity: u8,
    pub timestamp: Option<DateTime<Utc>>,
    pub hostname: Option<String>,
    pub app_name: Option<String>,
    pub proc_id: Option<String>,
    pub msg_id: Option<String>,
    pub message: String,
    pub structured_data: Vec<(String, Vec<(String, String)>)>,
    pub source_addr: SocketAddr,
}

pub struct SyslogParser;

impl SyslogParser {
    pub fn new() -> Self { Self }

    /// Parse RFC 3164 syslog message.
    pub fn parse_rfc3164(&self, raw: &str, source: SocketAddr) -> Option<SyslogMessage> {
        if !raw.starts_with('<') { return None; }
        let pri_end = raw.find('>')?;
        let pri: u8 = raw[1..pri_end].parse().ok()?;
        let rest = &raw[pri_end + 1..];

        Some(SyslogMessage {
            facility: pri / 8,
            severity: pri % 8,
            timestamp: None,
            hostname: rest.split_whitespace().next().map(|s| s.to_string()),
            app_name: None,
            proc_id: None,
            msg_id: None,
            message: rest.to_string(),
            structured_data: Vec::new(),
            source_addr: source,
        })
    }

    /// Parse RFC 5424 syslog message.
    pub fn parse_rfc5424(&self, raw: &str, source: SocketAddr) -> Option<SyslogMessage> {
        if !raw.starts_with('<') { return None; }
        let pri_end = raw.find('>')?;
        let pri: u8 = raw[1..pri_end].parse().ok()?;
        let rest = &raw[pri_end + 1..];
        let parts: Vec<&str> = rest.splitn(8, ' ').collect();

        Some(SyslogMessage {
            facility: pri / 8,
            severity: pri % 8,
            timestamp: None,
            hostname: parts.get(2).filter(|s| **s != "-").map(|s| s.to_string()),
            app_name: parts.get(3).filter(|s| **s != "-").map(|s| s.to_string()),
            proc_id: parts.get(4).filter(|s| **s != "-").map(|s| s.to_string()),
            msg_id: parts.get(5).filter(|s| **s != "-").map(|s| s.to_string()),
            message: parts.get(7).unwrap_or(&"").to_string(),
            structured_data: Vec::new(),
            source_addr: source,
        })
    }
}

impl Default for SyslogParser {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 514)
    }

    #[test]
    fn test_parse_rfc3164() {
        let parser = SyslogParser::new();
        let msg = "<34>Oct 11 22:14:15 mymachine su: 'su root' failed";
        let result = parser.parse_rfc3164(msg, test_addr());
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.facility, 4); // auth
        assert_eq!(result.severity, 2); // critical
    }

    #[test]
    fn test_parse_rfc5424() {
        let parser = SyslogParser::new();
        let msg = "<165>1 2024-01-01T12:00:00Z host app 1234 ID47 - Test message";
        let result = parser.parse_rfc5424(msg, test_addr());
        assert!(result.is_some());
        let result = result.unwrap();
        assert_eq!(result.app_name.as_deref(), Some("app"));
    }
}
