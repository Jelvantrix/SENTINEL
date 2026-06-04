//! Protocol dissection — parse network protocols at the byte level.

use serde::{Deserialize, Serialize};

/// Dissected protocol result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolDissection {
    /// Protocol identified.
    pub protocol: Protocol,
    /// Protocol-specific fields.
    pub fields: Vec<ProtocolField>,
    /// Raw payload (hex).
    pub payload_hex: String,
    /// Anomalies detected.
    pub anomalies: Vec<String>,
}

/// Known protocols.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Protocol {
    /// HTTP/1.x.
    Http,
    /// DNS.
    Dns,
    /// TLS/SSL.
    Tls,
    /// SSH.
    Ssh,
    /// SMB.
    Smb,
    /// FTP.
    Ftp,
    /// SMTP.
    Smtp,
    /// ICMP.
    Icmp,
    /// Unknown.
    Unknown,
}

/// A parsed protocol field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolField {
    /// Field name.
    pub name: String,
    /// Field value.
    pub value: String,
    /// Is this field anomalous.
    pub anomalous: bool,
}

/// Detect protocol from port and payload.
pub fn detect_protocol(port: u16, payload: &[u8]) -> Protocol {
    // Try payload-based detection first
    if payload.len() >= 4 {
        if payload.starts_with(b"HTTP") || payload.starts_with(b"GET ") || payload.starts_with(b"POST ") {
            return Protocol::Http;
        }
        if payload.starts_with(b"SSH-") {
            return Protocol::Ssh;
        }
        if payload[0] == 0x16 && payload[1] == 0x03 { // TLS handshake
            return Protocol::Tls;
        }
        if payload.starts_with(b"\xffSMB") || payload.starts_with(b"\xfeSMB") {
            return Protocol::Smb;
        }
        if payload.starts_with(b"220 ") || payload.starts_with(b"USER ") {
            return Protocol::Ftp;
        }
        if payload.starts_with(b"EHLO") || payload.starts_with(b"MAIL FROM") {
            return Protocol::Smtp;
        }
    }

    // Fall back to port-based
    match port {
        80 | 8080 | 8443 => Protocol::Http,
        443 => Protocol::Tls,
        22 => Protocol::Ssh,
        53 => Protocol::Dns,
        445 | 139 => Protocol::Smb,
        21 => Protocol::Ftp,
        25 | 587 => Protocol::Smtp,
        _ => Protocol::Unknown,
    }
}

/// Dissect HTTP request.
pub fn dissect_http(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = std::str::from_utf8(payload).ok()?;
    let mut fields = Vec::new();
    let mut anomalies = Vec::new();

    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() { return None; }

    // Request line
    let parts: Vec<&str> = lines[0].split_whitespace().collect();
    if parts.len() >= 3 {
        fields.push(ProtocolField { name: "method".into(), value: parts[0].into(), anomalous: false });
        fields.push(ProtocolField { name: "uri".into(), value: parts[1].into(), anomalous: parts[1].contains("..") || parts[1].contains("etc/passwd") });
        if parts[1].contains("..") { anomalies.push("Path traversal attempt".into()); }
        if parts[1].contains("'") || parts[1].contains("--") { anomalies.push("Possible SQL injection".into()); }
        if parts[1].contains("<script") { anomalies.push("Possible XSS attempt".into()); }
    }

    // Headers
    for line in &lines[1..] {
        if let Some((key, value)) = line.split_once(':') {
            fields.push(ProtocolField {
                name: key.trim().to_lowercase(),
                value: value.trim().into(),
                anomalous: false,
            });
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::Http, fields, payload_hex: hex_encode(&payload[..payload.len().min(256)]), anomalies,
    })
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_http() {
        assert_eq!(detect_protocol(80, b"GET / HTTP/1.1"), Protocol::Http);
        assert_eq!(detect_protocol(22, b"SSH-2.0-OpenSSH"), Protocol::Ssh);
    }

    #[test]
    fn test_detect_tls() {
        assert_eq!(detect_protocol(443, &[0x16, 0x03, 0x01, 0x00]), Protocol::Tls);
    }

    #[test]
    fn test_dissect_http() {
        let payload = b"GET /../../etc/passwd HTTP/1.1\r\nHost: target.com\r\n";
        let result = dissect_http(payload).unwrap();
        assert_eq!(result.protocol, Protocol::Http);
        assert!(!result.anomalies.is_empty());
    }

    #[test]
    fn test_port_fallback() {
        assert_eq!(detect_protocol(53, &[]), Protocol::Dns);
        assert_eq!(detect_protocol(445, &[]), Protocol::Smb);
    }
}
