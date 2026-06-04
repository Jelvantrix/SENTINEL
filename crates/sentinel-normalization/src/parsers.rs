/// Parser trait for extending normalization with new source formats.
/// Each parser converts raw source-specific data into JSON Value
/// that the Normalizer then maps to NormalizedEvent.
pub trait Parser: Send + Sync {
    fn name(&self) -> &str;
    fn can_parse(&self, raw: &str) -> bool;
    fn parse(&self, raw: &str) -> Result<serde_json::Value, ParseError>;
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("Invalid format: {0}")]
    InvalidFormat(String),

    #[error("Missing field: {0}")]
    MissingField(String),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// JSON Lines parser — handles JSONL input
pub struct JsonLinesParser;

impl Parser for JsonLinesParser {
    fn name(&self) -> &str {
        "jsonl"
    }

    fn can_parse(&self, raw: &str) -> bool {
        raw.trim_start().starts_with('{')
    }

    fn parse(&self, raw: &str) -> Result<serde_json::Value, ParseError> {
        serde_json::from_str(raw).map_err(ParseError::Json)
    }
}

/// CSV parser scaffold — will handle CSV with schema inference
pub struct CsvParser {
    pub delimiter: u8,
    pub has_header: bool,
}

impl Default for CsvParser {
    fn default() -> Self {
        Self {
            delimiter: b',',
            has_header: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jsonl_parser() {
        let parser = JsonLinesParser;
        assert!(parser.can_parse(r#"{"key": "value"}"#));
        assert!(!parser.can_parse("not json"));

        let result = parser.parse(r#"{"hostname": "test", "pid": 123}"#).unwrap();
        assert_eq!(result["hostname"], "test");
        assert_eq!(result["pid"], 123);
    }
}
