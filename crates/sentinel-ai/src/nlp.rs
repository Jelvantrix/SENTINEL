//! NLP log analysis — extract meaning from log entries using pattern matching and entity extraction.

use serde::{Deserialize, Serialize};

/// Extracted entities from a log line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedEntities {
    /// IP addresses found.
    pub ip_addresses: Vec<String>,
    /// Hostnames found.
    pub hostnames: Vec<String>,
    /// File paths found.
    pub file_paths: Vec<String>,
    /// Usernames found.
    pub usernames: Vec<String>,
    /// Ports found.
    pub ports: Vec<u16>,
    /// URLs found.
    pub urls: Vec<String>,
    /// Email addresses found.
    pub emails: Vec<String>,
    /// Hashes found (MD5, SHA1, SHA256).
    pub hashes: Vec<String>,
    /// Event severity inferred.
    pub severity: LogSeverity,
    /// Category inferred.
    pub category: LogCategory,
}

/// Inferred log severity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum LogSeverity {
    /// Informational.
    Info,
    /// Warning.
    Warning,
    /// Error.
    Error,
    /// Critical.
    Critical,
    /// Unknown.
    Unknown,
}

/// Inferred log category.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum LogCategory {
    /// Authentication event.
    Authentication,
    /// Network event.
    Network,
    /// File system event.
    FileSystem,
    /// Process event.
    Process,
    /// Security alert.
    Security,
    /// System event.
    System,
    /// Unknown.
    Unknown,
}

/// Extract entities from a log line.
pub fn extract_entities(log_line: &str) -> ExtractedEntities {
    ExtractedEntities {
        ip_addresses: extract_ips(log_line),
        hostnames: extract_hostnames(log_line),
        file_paths: extract_paths(log_line),
        usernames: extract_usernames(log_line),
        ports: extract_ports(log_line),
        urls: extract_urls(log_line),
        emails: extract_emails(log_line),
        hashes: extract_hashes(log_line),
        severity: infer_severity(log_line),
        category: infer_category(log_line),
    }
}

fn extract_ips(text: &str) -> Vec<String> {
    let mut ips = Vec::new();
    let words: Vec<&str> = text.split(|c: char| !c.is_ascii_digit() && c != '.').collect();
    for word in words {
        let parts: Vec<&str> = word.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
            ips.push(word.to_string());
        }
    }
    ips
}

fn extract_hostnames(text: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for word in text.split_whitespace() {
        let cleaned = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '-');
        if cleaned.contains('.') && cleaned.len() > 4 {
            let parts: Vec<&str> = cleaned.split('.').collect();
            if parts.len() >= 2 && parts.last().map(|p| p.len() >= 2 && p.chars().all(|c| c.is_alphabetic())).unwrap_or(false) {
                if !cleaned.chars().all(|c| c.is_ascii_digit() || c == '.') {
                    hosts.push(cleaned.to_string());
                }
            }
        }
    }
    hosts
}

fn extract_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for word in text.split_whitespace() {
        let cleaned = word.trim_matches(|c: char| c == '\'' || c == '"' || c == ',' || c == ';');
        if (cleaned.starts_with('/') && cleaned.len() > 2) || (cleaned.len() > 3 && cleaned.chars().nth(1) == Some(':') && cleaned.chars().nth(2) == Some('\\')) {
            paths.push(cleaned.to_string());
        }
    }
    paths
}

fn extract_usernames(text: &str) -> Vec<String> {
    let mut users = Vec::new();
    let patterns = ["user=", "username=", "User ", "user ", "account=", "login=", "uid="];
    let lower = text.to_lowercase();
    for pattern in &patterns {
        if let Some(pos) = lower.find(pattern) {
            let start = pos + pattern.len();
            let rest = &text[start..];
            let end = rest.find(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '"' || c == '\'').unwrap_or(rest.len());
            let user = rest[..end].to_string();
            if !user.is_empty() && user.len() < 64 {
                users.push(user);
            }
        }
    }
    users
}

fn extract_ports(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    let patterns = ["port=", "port ", "dport=", "sport=", ":"];
    for pattern in &patterns {
        if let Some(pos) = text.find(pattern) {
            let start = pos + pattern.len();
            let rest = &text[start..];
            let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(port) = num_str.parse::<u16>() {
                if port > 0 {
                    ports.push(port);
                }
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn extract_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for word in text.split_whitespace() {
        let cleaned = word.trim_matches(|c: char| c == '"' || c == '\'' || c == ',' || c == ';');
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") || cleaned.starts_with("ftp://") {
            urls.push(cleaned.to_string());
        }
    }
    urls
}

fn extract_emails(text: &str) -> Vec<String> {
    let mut emails = Vec::new();
    for word in text.split_whitespace() {
        let cleaned = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '@' && c != '.' && c != '-' && c != '_');
        if cleaned.contains('@') && cleaned.contains('.') {
            let parts: Vec<&str> = cleaned.split('@').collect();
            if parts.len() == 2 && !parts[0].is_empty() && parts[1].contains('.') {
                emails.push(cleaned.to_string());
            }
        }
    }
    emails
}

fn extract_hashes(text: &str) -> Vec<String> {
    let mut hashes = Vec::new();
    for word in text.split_whitespace() {
        let cleaned = word.trim_matches(|c: char| !c.is_alphanumeric());
        if cleaned.len() == 32 && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
            hashes.push(cleaned.to_string()); // MD5
        } else if cleaned.len() == 40 && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
            hashes.push(cleaned.to_string()); // SHA1
        } else if cleaned.len() == 64 && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
            hashes.push(cleaned.to_string()); // SHA256
        }
    }
    hashes
}

fn infer_severity(text: &str) -> LogSeverity {
    let lower = text.to_lowercase();
    if lower.contains("critical") || lower.contains("fatal") || lower.contains("emergency") || lower.contains("panic") {
        LogSeverity::Critical
    } else if lower.contains("error") || lower.contains("fail") || lower.contains("denied") || lower.contains("reject") {
        LogSeverity::Error
    } else if lower.contains("warn") || lower.contains("alert") || lower.contains("suspicious") {
        LogSeverity::Warning
    } else if lower.contains("info") || lower.contains("success") || lower.contains("accept") {
        LogSeverity::Info
    } else {
        LogSeverity::Unknown
    }
}

fn infer_category(text: &str) -> LogCategory {
    let lower = text.to_lowercase();
    if lower.contains("login") || lower.contains("auth") || lower.contains("password") || lower.contains("session") || lower.contains("sshd") {
        LogCategory::Authentication
    } else if lower.contains("connect") || lower.contains("tcp") || lower.contains("udp") || lower.contains("dns") || lower.contains("firewall") {
        LogCategory::Network
    } else if lower.contains("file") || lower.contains("write") || lower.contains("read") || lower.contains("delete") || lower.contains("mkdir") {
        LogCategory::FileSystem
    } else if lower.contains("exec") || lower.contains("process") || lower.contains("fork") || lower.contains("spawn") || lower.contains("pid") {
        LogCategory::Process
    } else if lower.contains("intrusion") || lower.contains("attack") || lower.contains("malware") || lower.contains("exploit") {
        LogCategory::Security
    } else {
        LogCategory::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ips() {
        let entities = extract_entities("Connection from 192.168.1.100 to 10.0.0.1 on port 443");
        assert!(entities.ip_addresses.contains(&"192.168.1.100".to_string()));
        assert!(entities.ip_addresses.contains(&"10.0.0.1".to_string()));
    }

    #[test]
    fn test_extract_paths() {
        let entities = extract_entities("File '/etc/passwd' accessed by process");
        assert!(entities.file_paths.iter().any(|p| p.contains("/etc/passwd")));
    }

    #[test]
    fn test_extract_users() {
        let entities = extract_entities("Failed login for user=admin from 10.0.0.1");
        assert!(entities.usernames.contains(&"admin".to_string()));
    }

    #[test]
    fn test_severity() {
        assert_eq!(infer_severity("CRITICAL: system failure"), LogSeverity::Critical);
        assert_eq!(infer_severity("error: connection refused"), LogSeverity::Error);
        assert_eq!(infer_severity("warning: disk space low"), LogSeverity::Warning);
    }

    #[test]
    fn test_category() {
        assert_eq!(infer_category("sshd: Failed password for admin"), LogCategory::Authentication);
        assert_eq!(infer_category("TCP connection established to 1.2.3.4"), LogCategory::Network);
    }

    #[test]
    fn test_extract_urls() {
        let entities = extract_entities("Downloaded from https://evil.com/payload.exe");
        assert!(entities.urls.iter().any(|u| u.contains("evil.com")));
    }
}
