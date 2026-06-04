//! THQL query executor.

use super::{ThqlAst, HuntResult};
use uuid::Uuid;

pub struct ThqlExecutor;

impl ThqlExecutor {
    pub fn new() -> Self { Self }

    /// Execute a parsed THQL AST against available data.
    pub fn execute(&self, ast: &ThqlAst) -> crate::Result<HuntResult> {
        let start = std::time::Instant::now();
        let results = match ast {
            ThqlAst::Select { fields, source, filter: _, limit } => {
                vec![serde_json::json!({
                    "query_type": "select",
                    "source": source,
                    "fields": fields,
                    "limit": limit,
                    "note": "Execute against live data store"
                })]
            }
            ThqlAst::Ancestry { pid, depth } => {
                vec![serde_json::json!({
                    "query_type": "ancestry",
                    "pid": pid,
                    "depth": depth,
                })]
            }
            ThqlAst::Neighborhood { entity_id, depth } => {
                vec![serde_json::json!({
                    "query_type": "neighborhood",
                    "entity_id": entity_id,
                    "depth": depth,
                })]
            }
            ThqlAst::FirstSeen { value } => {
                vec![serde_json::json!({
                    "query_type": "first_seen",
                    "value": value,
                })]
            }
            ThqlAst::SinceBaseline { entity, metric } => {
                vec![serde_json::json!({
                    "query_type": "since_baseline",
                    "entity": entity,
                    "metric": metric,
                })]
            }
        };

        Ok(HuntResult {
            hunt_id: Uuid::new_v4(),
            query: format!("{:?}", ast),
            result_count: results.len(),
            results,
            execution_time_ms: start.elapsed().as_millis() as u64,
        })
    }
}

impl Default for ThqlExecutor {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_execute_select() {
        let executor = ThqlExecutor::new();
        let ast = ThqlAst::Select {
            fields: vec!["*".to_string()],
            source: "events".to_string(),
            filter: None,
            limit: Some(10),
        };
        let result = executor.execute(&ast).unwrap();
        assert_eq!(result.result_count, 1);
    }

    #[test]
    fn test_execute_ancestry() {
        let executor = ThqlExecutor::new();
        let ast = ThqlAst::Ancestry { pid: 1234, depth: Some(5) };
        let result = executor.execute(&ast).unwrap();
        assert_eq!(result.result_count, 1);
    }
}
