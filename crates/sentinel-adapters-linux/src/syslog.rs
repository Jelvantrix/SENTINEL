use crate::{AdapterError, Result};
use serde_json::{json, Value};

/// Parse a standard syslog line into structured JSON
pub fn parse_syslog_line(line: &str) -> Result<Value> {
    let parts: Vec<&str> = line.splitn(4, ' ').collect();
    if parts.len() < 4 {
        return Err(AdapterError::Parse(format!(
            "Invalid syslog format: {}",
            line
        )));
    }

    let timestamp_str = format!("{} {}", parts[0], parts[1]);
    let hostname = parts[2];
    let message = parts[3];

    let (facility, msg) = if let Some(colon_pos) = message.find(':') {
        (&message[..colon_pos], message[colon_pos + 1..].trim())
    } else {
        ("unknown", message)
    };

    Ok(json!({
        "timestamp_raw": timestamp_str,
        "hostname": hostname,
        "facility": facility,
        "message": msg,
    }))
}

/// Parse multiple syslog lines from a file content
pub fn parse_syslog_content(content: &str) -> Vec<Value> {
    content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| parse_syslog_line(line).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_syslog_line() {
        let line = "Mar 15 web-server-01 sshd[1234]: Accepted publickey for admin from 10.0.0.5";
        let result = parse_syslog_line(line).unwrap();
        assert_eq!(result["hostname"], "web-server-01");
        assert!(result["message"]
            .as_str()
            .unwrap()
            .contains("Accepted publickey"));
    }
}
