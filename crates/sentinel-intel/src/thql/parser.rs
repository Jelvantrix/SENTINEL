//! THQL query parser.

use super::{ThqlAst, ThqlExpr, Completion, CompletionType};

pub struct ThqlParser;

impl ThqlParser {
    pub fn new() -> Self { Self }

    /// Parse a THQL query string into an AST.
    pub fn parse(&self, query: &str) -> crate::Result<ThqlAst> {
        let trimmed = query.trim().to_uppercase();

        if trimmed.starts_with("ANCESTRY") {
            return self.parse_ancestry(query);
        }
        if trimmed.starts_with("NEIGHBORHOOD") {
            return self.parse_neighborhood(query);
        }
        if trimmed.starts_with("FIRST_SEEN") {
            return self.parse_first_seen(query);
        }
        if trimmed.starts_with("SELECT") || trimmed.starts_with("SHOW") {
            return self.parse_select(query);
        }

        Err(crate::IntelError::Query(format!("Unrecognized query: {}", query)))
    }

    fn parse_ancestry(&self, query: &str) -> crate::Result<ThqlAst> {
        let parts: Vec<&str> = query.split_whitespace().collect();
        let pid: u32 = parts.get(1)
            .ok_or_else(|| crate::IntelError::Query("ANCESTRY requires PID".to_string()))?
            .parse()
            .map_err(|_| crate::IntelError::Query("Invalid PID".to_string()))?;
        let depth = parts.get(2).and_then(|s| s.parse().ok());
        Ok(ThqlAst::Ancestry { pid, depth })
    }

    fn parse_neighborhood(&self, query: &str) -> crate::Result<ThqlAst> {
        let parts: Vec<&str> = query.split_whitespace().collect();
        let entity_id = parts.get(1)
            .ok_or_else(|| crate::IntelError::Query("NEIGHBORHOOD requires entity_id".to_string()))?
            .to_string();
        let depth: u32 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(2);
        Ok(ThqlAst::Neighborhood { entity_id, depth })
    }

    fn parse_first_seen(&self, query: &str) -> crate::Result<ThqlAst> {
        let parts: Vec<&str> = query.split_whitespace().collect();
        let value = parts.get(1)
            .ok_or_else(|| crate::IntelError::Query("FIRST_SEEN requires value".to_string()))?
            .to_string();
        Ok(ThqlAst::FirstSeen { value })
    }

    fn parse_select(&self, query: &str) -> crate::Result<ThqlAst> {
        // Simple SELECT parser: SELECT fields FROM source WHERE conditions LIMIT n
        let upper = query.to_uppercase();
        let from_pos = upper.find("FROM").unwrap_or(query.len());
        let where_pos = upper.find("WHERE");
        let limit_pos = upper.find("LIMIT");

        let fields_str = &query[6..from_pos].trim();
        let fields: Vec<String> = fields_str.split(',').map(|s| s.trim().to_string()).collect();

        let source_end = where_pos.or(limit_pos).unwrap_or(query.len());
        let source = if from_pos < query.len() {
            query[from_pos + 4..source_end].trim().to_string()
        } else {
            "events".to_string()
        };

        let filter = where_pos.map(|wp| {
            let filter_end = limit_pos.unwrap_or(query.len());
            let filter_str = query[wp + 5..filter_end].trim();
            Box::new(parse_simple_filter(filter_str))
        });

        let limit = limit_pos.and_then(|lp| {
            query[lp + 5..].trim().parse().ok()
        });

        Ok(ThqlAst::Select { fields, source, filter, limit })
    }

    /// Suggest completions for partial queries.
    pub fn suggest_completions(&self, partial: &str) -> Vec<Completion> {
        let keywords = ["SELECT", "FROM", "WHERE", "LIMIT", "ANCESTRY", "NEIGHBORHOOD", "FIRST_SEEN", "SINCE_BASELINE", "ENTROPY"];
        let functions = ["ANCESTRY()", "NEIGHBORHOOD()", "SINCE_BASELINE()", "TEMPORAL_JOIN()", "ENTROPY()", "FIRST_SEEN()", "LATERAL_PATH()"];
        let _fields = ["event_type", "timestamp", "severity", "host.hostname", "process.name", "process.pid", "network.dst_ip", "file.path"];
        let _sources = ["events", "processes", "network_flows", "files", "identities", "assets", "alerts"];

        let upper = partial.to_uppercase();
        let mut completions = Vec::new();

        for kw in &keywords {
            if kw.starts_with(&upper) || upper.is_empty() {
                completions.push(Completion { text: kw.to_string(), completion_type: CompletionType::Keyword });
            }
        }
        for f in &functions {
            if f.to_uppercase().starts_with(&upper) {
                completions.push(Completion { text: f.to_string(), completion_type: CompletionType::Function });
            }
        }

        completions
    }
}

impl Default for ThqlParser {
    fn default() -> Self { Self::new() }
}

fn parse_simple_filter(s: &str) -> ThqlExpr {
    if let Some(pos) = s.find('=') {
        let field = s[..pos].trim().to_string();
        let value = s[pos + 1..].trim().trim_matches('\'').trim_matches('"').to_string();
        ThqlExpr::Eq(field, value)
    } else if let Some(pos) = s.find("CONTAINS") {
        let field = s[..pos].trim().to_string();
        let value = s[pos + 8..].trim().trim_matches('\'').trim_matches('"').to_string();
        ThqlExpr::Contains(field, value)
    } else {
        ThqlExpr::Eq("*".to_string(), s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ancestry() {
        let parser = ThqlParser::new();
        let result = parser.parse("ANCESTRY 1234");
        assert!(result.is_ok());
        match result.unwrap() {
            ThqlAst::Ancestry { pid, depth } => {
                assert_eq!(pid, 1234);
                assert!(depth.is_none());
            }
            _ => panic!("Expected Ancestry"),
        }
    }

    #[test]
    fn test_parse_select() {
        let parser = ThqlParser::new();
        let result = parser.parse("SELECT * FROM events WHERE severity = 'high' LIMIT 10");
        assert!(result.is_ok());
        match result.unwrap() {
            ThqlAst::Select { fields, source, filter, limit } => {
                assert_eq!(fields, vec!["*"]);
                assert_eq!(source, "events");
                assert!(filter.is_some());
                assert_eq!(limit, Some(10));
            }
            _ => panic!("Expected Select"),
        }
    }

    #[test]
    fn test_completions() {
        let parser = ThqlParser::new();
        let completions = parser.suggest_completions("SEL");
        assert!(completions.iter().any(|c| c.text == "SELECT"));
    }
}
