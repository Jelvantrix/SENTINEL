use crate::ingestor::RawEvent;
use crate::{IngestionError, Result};
use sentinel_events::SourceType;
use serde_json::Value;
use std::path::Path;
use tracing::{info, warn};

/// CSV file importer — reads CSV files and converts rows to raw events.
/// Supports header detection and configurable field mapping.
pub struct CsvImporter {
    source_type: SourceType,
    delimiter: u8,
    has_header: bool,
}

impl CsvImporter {
    pub fn new(source_type: SourceType) -> Self {
        Self {
            source_type,
            delimiter: b',',
            has_header: true,
        }
    }

    pub fn with_delimiter(mut self, delimiter: u8) -> Self {
        self.delimiter = delimiter;
        self
    }

    pub fn with_header(mut self, has_header: bool) -> Self {
        self.has_header = has_header;
        self
    }

    /// Import a CSV file and return raw events
    pub async fn import_file(&self, path: &Path) -> Result<Vec<RawEvent>> {
        let content = tokio::fs::read_to_string(path)
            .await
            .map_err(IngestionError::Io)?;

        self.import_string(&content, Some(path.to_string_lossy().to_string()))
    }

    /// Import CSV data from a string
    pub fn import_string(&self, data: &str, source_path: Option<String>) -> Result<Vec<RawEvent>> {
        let mut reader = csv::ReaderBuilder::new()
            .delimiter(self.delimiter)
            .has_headers(self.has_header)
            .from_reader(data.as_bytes());

        let headers: Vec<String> = if self.has_header {
            reader
                .headers()
                .map_err(|e| IngestionError::Parse(e.to_string()))?
                .iter()
                .map(|h| h.to_string())
                .collect()
        } else {
            Vec::new()
        };

        let mut events = Vec::new();

        for (idx, result) in reader.records().enumerate() {
            match result {
                Ok(record) => {
                    let data: Value = if !headers.is_empty() {
                        let mut map = serde_json::Map::new();
                        for (i, field) in record.iter().enumerate() {
                            let key = headers.get(i).cloned().unwrap_or_else(|| format!("field_{}", i));
                            map.insert(key, Value::String(field.to_string()));
                        }
                        Value::Object(map)
                    } else {
                        let fields: Vec<Value> = record.iter().map(|f| Value::String(f.to_string())).collect();
                        Value::Array(fields)
                    };

                    events.push(RawEvent {
                        source_type: self.source_type.clone(),
                        data,
                        source_path: source_path.clone(),
                    });
                }
                Err(e) => {
                    warn!("Skipping CSV row {}: {}", idx, e);
                }
            }
        }

        info!("Imported {} records from CSV", events.len());
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_csv_import_with_headers() {
        let csv_data = "timestamp,hostname,event_type,message\n\
                        2024-01-01T00:00:00Z,host1,process.start,bash started\n\
                        2024-01-01T00:00:01Z,host2,file.write,config written";

        let importer = CsvImporter::new(SourceType::Manual);
        let events = importer.import_string(csv_data, None).unwrap();

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].data["hostname"], "host1");
        assert_eq!(events[1].data["event_type"], "file.write");
    }

    #[test]
    fn test_csv_import_without_headers() {
        let csv_data = "2024-01-01,host1,process.start\n2024-01-02,host2,file.write";

        let importer = CsvImporter::new(SourceType::Manual).with_header(false);
        let events = importer.import_string(csv_data, None).unwrap();

        assert_eq!(events.len(), 2);
    }

    #[test]
    fn test_tsv_import() {
        let tsv_data = "timestamp\thostname\tmessage\n\
                        2024-01-01\thost1\ttest event";

        let importer = CsvImporter::new(SourceType::Manual).with_delimiter(b'\t');
        let events = importer.import_string(tsv_data, None).unwrap();

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["hostname"], "host1");
    }
}
