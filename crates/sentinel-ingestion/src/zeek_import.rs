use crate::ingestor::RawEvent;
use crate::{IngestionError, Result};
use sentinel_events::SourceType;
use serde_json::{json, Value};
use std::path::Path;
use tracing::info;

/// Zeek (Bro) log importer — parses Zeek TSV log format with #fields header.
pub struct ZeekImporter;

impl ZeekImporter {
    pub fn new() -> Self {
        Self
    }

    /// Import a Zeek log file
    pub async fn import_file(&self, path: &Path) -> Result<Vec<RawEvent>> {
        let content = tokio::fs::read_to_string(path)
            .await
            .map_err(IngestionError::Io)?;

        let events = self.import_string(&content, Some(path.to_string_lossy().to_string()))?;
        info!("Imported {} Zeek events from {:?}", events.len(), path);
        Ok(events)
    }

    /// Import Zeek data from a string
    pub fn import_string(
        &self,
        data: &str,
        source_path: Option<String>,
    ) -> Result<Vec<RawEvent>> {
        let mut fields: Vec<String> = Vec::new();
        let mut separator = '\t';
        let mut events = Vec::new();

        for line in data.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            // Parse header lines
            if line.starts_with('#') {
                if let Some(fields_str) = line.strip_prefix("#fields") {
                    fields = fields_str
                        .trim()
                        .split(separator)
                        .map(|s| s.trim().to_string())
                        .collect();
                } else if let Some(sep_str) = line.strip_prefix("#separator") {
                    let sep = sep_str.trim();
                    if sep == "\\x09" {
                        separator = '\t';
                    } else if sep.len() == 1 {
                        separator = sep.chars().next().unwrap_or('\t');
                    }
                }
                continue;
            }

            // Parse data lines
            let values: Vec<&str> = line.split(separator).collect();

            let data: Value = if !fields.is_empty() {
                let mut map = serde_json::Map::new();
                for (i, field) in fields.iter().enumerate() {
                    let value = values.get(i).copied().unwrap_or("-");
                    // Zeek uses "-" for empty fields and "(empty)" for empty strings
                    if value != "-" && value != "(empty)" {
                        map.insert(field.clone(), json!(value));
                    }
                }
                Value::Object(map)
            } else {
                json!({ "raw": line })
            };

            events.push(RawEvent {
                source_type: SourceType::Zeek,
                data,
                source_path: source_path.clone(),
            });
        }

        Ok(events)
    }

    /// Detect which Zeek log type this is based on filename or fields
    pub fn detect_log_type(filename: &str, fields: &[String]) -> ZeekLogType {
        let name_lower = filename.to_lowercase();
        if name_lower.contains("conn") {
            return ZeekLogType::Conn;
        }
        if name_lower.contains("dns") {
            return ZeekLogType::Dns;
        }
        if name_lower.contains("http") {
            return ZeekLogType::Http;
        }
        if name_lower.contains("ssl") || name_lower.contains("tls") {
            return ZeekLogType::Ssl;
        }
        if name_lower.contains("files") {
            return ZeekLogType::Files;
        }

        // Detect by fields
        if fields.contains(&"id.orig_h".to_string()) && fields.contains(&"service".to_string()) {
            ZeekLogType::Conn
        } else if fields.contains(&"query".to_string()) && fields.contains(&"qtype".to_string()) {
            ZeekLogType::Dns
        } else if fields.contains(&"method".to_string()) && fields.contains(&"uri".to_string()) {
            ZeekLogType::Http
        } else {
            ZeekLogType::Unknown
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZeekLogType {
    Conn,
    Dns,
    Http,
    Ssl,
    Files,
    Notice,
    Weird,
    Unknown,
}

impl Default for ZeekImporter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zeek_conn_log() {
        let zeek_data = "#separator \\x09\n\
                         #fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\n\
                         1705312200.000000\tCjk2Lb3Z\t192.168.1.10\t49152\t93.184.216.34\t443\ttcp\tssl";

        let importer = ZeekImporter::new();
        let events = importer.import_string(zeek_data, None).unwrap();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["id.orig_h"], "192.168.1.10");
        assert_eq!(events[0].data["id.resp_h"], "93.184.216.34");
        assert_eq!(events[0].data["proto"], "tcp");
    }

    #[test]
    fn test_zeek_dns_log() {
        let zeek_data = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype\n\
                         1705312200.000000\tDab4Xy\t192.168.1.10\t54321\t8.8.8.8\t53\tudp\texample.com\tA";

        let importer = ZeekImporter::new();
        let events = importer.import_string(zeek_data, None).unwrap();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["query"], "example.com");
    }

    #[test]
    fn test_zeek_log_type_detection() {
        let fields = vec!["id.orig_h".to_string(), "service".to_string()];
        assert_eq!(ZeekImporter::detect_log_type("conn.log", &fields), ZeekLogType::Conn);

        assert_eq!(ZeekImporter::detect_log_type("dns.log", &[]), ZeekLogType::Dns);
    }
}
