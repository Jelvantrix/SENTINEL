use crate::csv_import::CsvImporter;
use crate::evtx_import::EvtxImporter;
use crate::ingestor::RawEvent;
use crate::syslog_import::SyslogImporter;
use crate::zeek_import::ZeekImporter;
use crate::{IngestionError, Result};
use sentinel_events::SourceType;
use std::path::Path;
use tracing::{info, warn};

/// Batch importer — auto-detects file format and imports events.
pub struct BatchImporter;

impl BatchImporter {
    pub fn new() -> Self {
        Self
    }

    /// Auto-detect file format and import
    pub async fn import_file(&self, path: &Path) -> Result<Vec<RawEvent>> {
        let format = self.detect_format(path).await?;
        info!("Detected format {:?} for {:?}", format, path);

        match format {
            DetectedFormat::JsonLines => {
                let content = tokio::fs::read_to_string(path)
                    .await
                    .map_err(IngestionError::Io)?;
                self.import_jsonl(&content, Some(path.to_string_lossy().to_string()))
            }
            DetectedFormat::Csv => {
                let importer = CsvImporter::new(SourceType::Manual);
                importer.import_file(path).await
            }
            DetectedFormat::Tsv => {
                let importer = CsvImporter::new(SourceType::Manual).with_delimiter(b'\t');
                importer.import_file(path).await
            }
            DetectedFormat::Syslog => {
                let importer = SyslogImporter::new();
                importer.import_file(path).await
            }
            DetectedFormat::Zeek => {
                let importer = ZeekImporter::new();
                importer.import_file(path).await
            }
            DetectedFormat::EvtxJson => {
                let importer = EvtxImporter::new();
                importer.import_jsonl(path).await
            }
            DetectedFormat::Json => {
                let content = tokio::fs::read_to_string(path)
                    .await
                    .map_err(IngestionError::Io)?;
                self.import_json_array(&content, Some(path.to_string_lossy().to_string()))
            }
            DetectedFormat::Unknown => {
                Err(IngestionError::Parse(format!(
                    "Unable to detect format for {:?}",
                    path
                )))
            }
        }
    }

    /// Detect file format from extension and content
    async fn detect_format(&self, path: &Path) -> Result<DetectedFormat> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        match ext.as_str() {
            "jsonl" | "ndjson" => return Ok(DetectedFormat::JsonLines),
            "csv" => return Ok(DetectedFormat::Csv),
            "tsv" => return Ok(DetectedFormat::Tsv),
            "log" => {
                // Need to peek at content
            }
            "json" => {
                // Could be EVTX JSON export or generic JSON
                let content = tokio::fs::read_to_string(path)
                    .await
                    .map_err(IngestionError::Io)?;
                if content.contains("\"System\"") && content.contains("\"EventID\"") {
                    return Ok(DetectedFormat::EvtxJson);
                }
                let trimmed = content.trim();
                if trimmed.starts_with('[') {
                    return Ok(DetectedFormat::Json);
                }
                return Ok(DetectedFormat::JsonLines);
            }
            _ => {}
        }

        // Peek at first few lines
        let content = tokio::fs::read_to_string(path)
            .await
            .map_err(IngestionError::Io)?;

        let first_line = content.lines().next().unwrap_or("");

        if first_line.starts_with('#') && (first_line.contains("#separator") || first_line.contains("#fields")) {
            return Ok(DetectedFormat::Zeek);
        }

        if first_line.starts_with('<') && first_line.contains('>') {
            return Ok(DetectedFormat::Syslog);
        }

        if first_line.starts_with('{') {
            return Ok(DetectedFormat::JsonLines);
        }

        // BSD syslog format check (starts with month abbreviation)
        let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        if months.iter().any(|m| first_line.starts_with(m)) {
            return Ok(DetectedFormat::Syslog);
        }

        Ok(DetectedFormat::Unknown)
    }

    fn import_jsonl(&self, content: &str, source_path: Option<String>) -> Result<Vec<RawEvent>> {
        let mut events = Vec::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match serde_json::from_str(line) {
                Ok(data) => {
                    events.push(RawEvent {
                        source_type: SourceType::Manual,
                        data,
                        source_path: source_path.clone(),
                    });
                }
                Err(e) => {
                    warn!("Skipping unparseable JSONL line: {}", e);
                }
            }
        }
        Ok(events)
    }

    fn import_json_array(&self, content: &str, source_path: Option<String>) -> Result<Vec<RawEvent>> {
        let array: Vec<serde_json::Value> =
            serde_json::from_str(content).map_err(|e| IngestionError::Parse(e.to_string()))?;

        Ok(array
            .into_iter()
            .map(|data| RawEvent {
                source_type: SourceType::Manual,
                data,
                source_path: source_path.clone(),
            })
            .collect())
    }
}

impl Default for BatchImporter {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedFormat {
    JsonLines,
    Json,
    Csv,
    Tsv,
    Syslog,
    Zeek,
    EvtxJson,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[tokio::test]
    async fn test_batch_import_jsonl() {
        let mut file = NamedTempFile::with_suffix(".jsonl").unwrap();
        writeln!(file, r#"{{"hostname": "host1", "message": "test"}}"#).unwrap();
        writeln!(file, r#"{{"hostname": "host2", "message": "test2"}}"#).unwrap();

        let importer = BatchImporter::new();
        let events = importer.import_file(file.path()).await.unwrap();
        assert_eq!(events.len(), 2);
    }

    #[tokio::test]
    async fn test_batch_import_csv() {
        let mut file = NamedTempFile::with_suffix(".csv").unwrap();
        writeln!(file, "hostname,message").unwrap();
        writeln!(file, "host1,test event").unwrap();

        let importer = BatchImporter::new();
        let events = importer.import_file(file.path()).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["hostname"], "host1");
    }

    #[tokio::test]
    async fn test_batch_import_syslog() {
        let mut file = NamedTempFile::with_suffix(".log").unwrap();
        writeln!(file, "<34>Jan 15 10:30:00 myhost sshd: login accepted").unwrap();

        let importer = BatchImporter::new();
        let events = importer.import_file(file.path()).await.unwrap();
        assert_eq!(events.len(), 1);
    }
}
