//! Deep Zeek log integration — conn, dns, http, ssl, x509, notice, weird.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeekConnLog {
    pub uid: String,
    pub orig_h: String,
    pub orig_p: u16,
    pub resp_h: String,
    pub resp_p: u16,
    pub proto: String,
    pub service: Option<String>,
    pub duration: Option<f64>,
    pub orig_bytes: Option<u64>,
    pub resp_bytes: Option<u64>,
    pub conn_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeekDnsLog {
    pub uid: String,
    pub query: String,
    pub qtype_name: String,
    pub rcode_name: String,
    pub answers: Vec<String>,
}

pub struct ZeekDeepParser;

impl ZeekDeepParser {
    pub fn new() -> Self { Self }

    pub fn parse_conn_line(&self, line: &str) -> Option<ZeekConnLog> {
        if line.starts_with('#') { return None; }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 8 { return None; }

        Some(ZeekConnLog {
            uid: fields.get(1).unwrap_or(&"-").to_string(),
            orig_h: fields.get(2).unwrap_or(&"-").to_string(),
            orig_p: fields.get(3).and_then(|s| s.parse().ok()).unwrap_or(0),
            resp_h: fields.get(4).unwrap_or(&"-").to_string(),
            resp_p: fields.get(5).and_then(|s| s.parse().ok()).unwrap_or(0),
            proto: fields.get(6).unwrap_or(&"-").to_string(),
            service: fields.get(7).filter(|s| **s != "-").map(|s| s.to_string()),
            duration: fields.get(8).and_then(|s| s.parse().ok()),
            orig_bytes: fields.get(9).and_then(|s| s.parse().ok()),
            resp_bytes: fields.get(10).and_then(|s| s.parse().ok()),
            conn_state: fields.get(11).unwrap_or(&"-").to_string(),
        })
    }
}

impl Default for ZeekDeepParser {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_conn() {
        let parser = ZeekDeepParser::new();
        let line = "1234567890.123\tC123\t10.0.0.1\t1234\t10.0.0.2\t80\ttcp\thttp\t0.5\t100\t200\tSF";
        let result = parser.parse_conn_line(line);
        assert!(result.is_some());
        let conn = result.unwrap();
        assert_eq!(conn.orig_h, "10.0.0.1");
        assert_eq!(conn.resp_p, 80);
    }
}
