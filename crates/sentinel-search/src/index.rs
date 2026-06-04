use crate::{Result, SearchError};
use sentinel_events::NormalizedEvent;
use std::path::Path;
use tantivy::collector::TopDocs;
use tantivy::query::QueryParser;
use tantivy::schema::*;
use tantivy::{doc, Index, IndexWriter, ReloadPolicy};

/// Full-text search index powered by Tantivy (offline-capable, Rust-native)
pub struct SearchIndex {
    index: Index,
    schema: Schema,
}

impl SearchIndex {
    /// Create a new in-memory search index
    pub fn in_memory() -> Result<Self> {
        let schema = build_schema();
        let index = Index::create_in_ram(schema.clone());
        Ok(Self { index, schema })
    }

    /// Create a persistent search index at the given path
    pub fn persistent(path: &Path) -> Result<Self> {
        std::fs::create_dir_all(path).map_err(SearchError::Io)?;
        let schema = build_schema();
        let index = Index::create_in_dir(path, schema.clone())
            .or_else(|_| Index::open_in_dir(path))
            .map_err(|e| SearchError::Index(e.to_string()))?;
        Ok(Self { index, schema })
    }

    /// Index a normalized event for full-text search
    pub fn index_event(&self, event: &NormalizedEvent) -> Result<()> {
        let mut writer: IndexWriter = self
            .index
            .writer(50_000_000)
            .map_err(|e| SearchError::Index(e.to_string()))?;

        let event_id = self.schema.get_field("event_id").unwrap();
        let hostname = self.schema.get_field("hostname").unwrap();
        let content = self.schema.get_field("content").unwrap();
        let timestamp = self.schema.get_field("timestamp").unwrap();

        let content_text = format!(
            "{} {} {} {}",
            event.host.hostname,
            event.actor.user.as_deref().unwrap_or(""),
            event
                .process
                .as_ref()
                .map(|p| p.command_line.as_str())
                .unwrap_or(""),
            event.file.as_ref().map(|f| f.path.as_str()).unwrap_or(""),
        );

        writer
            .add_document(doc!(
                event_id => event.event_id.to_string(),
                hostname => event.host.hostname.clone(),
                content => content_text,
                timestamp => event.timestamp.to_rfc3339(),
            ))
            .map_err(|e| SearchError::Index(e.to_string()))?;

        writer
            .commit()
            .map_err(|e| SearchError::Index(e.to_string()))?;
        Ok(())
    }

    /// Search for events matching a query string
    pub fn search(&self, query_str: &str, limit: usize) -> Result<Vec<SearchResult>> {
        let reader = self
            .index
            .reader_builder()
            .reload_policy(ReloadPolicy::OnCommitWithDelay)
            .try_into()
            .map_err(|e: tantivy::TantivyError| SearchError::Index(e.to_string()))?;

        let searcher = reader.searcher();
        let content = self.schema.get_field("content").unwrap();
        let hostname = self.schema.get_field("hostname").unwrap();

        let query_parser = QueryParser::for_index(&self.index, vec![content, hostname]);
        let query = query_parser
            .parse_query(query_str)
            .map_err(|e| SearchError::Query(e.to_string()))?;

        let top_docs = searcher
            .search(&query, &TopDocs::with_limit(limit))
            .map_err(|e| SearchError::Query(e.to_string()))?;

        let event_id_field = self.schema.get_field("event_id").unwrap();
        let mut results = Vec::new();

        for (_score, doc_address) in top_docs {
            let doc: TantivyDocument = searcher
                .doc(doc_address)
                .map_err(|e| SearchError::Index(e.to_string()))?;
            if let Some(event_id_value) = doc.get_first(event_id_field) {
                if let Some(id_str) = event_id_value.as_str() {
                    results.push(SearchResult {
                        event_id: id_str.to_string(),
                        score: _score,
                    });
                }
            }
        }

        Ok(results)
    }
}

fn build_schema() -> Schema {
    let mut builder = Schema::builder();
    builder.add_text_field("event_id", STRING | STORED);
    builder.add_text_field("hostname", TEXT | STORED);
    builder.add_text_field("content", TEXT);
    builder.add_text_field("timestamp", STRING | STORED);
    builder.build()
}

#[derive(Debug, Clone)]
pub struct SearchResult {
    pub event_id: String,
    pub score: f32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinel_events::*;
    use uuid::Uuid;

    #[test]
    fn test_index_and_search() {
        let index = SearchIndex::in_memory().unwrap();

        let event = NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            HostInfo {
                hostname: "web-server-01".to_string(),
                ip: None,
                asset_id: None,
                os: OsType::Linux,
            },
            ActorInfo {
                user: Some("admin".to_string()),
                ..Default::default()
            },
            SourceInfo {
                source_type: SourceType::LinuxAudit,
                name: "test".to_string(),
                raw_event_id: None,
                parser_version: "1.0.0".to_string(),
                collection_host: "test".to_string(),
            },
        )
        .with_process(ProcessInfo {
            pid: 1234,
            ppid: 1,
            process_id: Uuid::new_v4(),
            parent_process_id: None,
            executable: "/usr/bin/curl".to_string(),
            command_line: "curl https://malicious.example.com".to_string(),
            working_directory: None,
            start_time: None,
            file_hash_sha256: None,
            is_elevated: false,
            ancestry_depth: 1,
        });

        index.index_event(&event).unwrap();

        let results = index.search("malicious", 10).unwrap();
        assert!(!results.is_empty());
    }
}
