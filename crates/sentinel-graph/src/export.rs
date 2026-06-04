use crate::engine::GraphEngine;
use crate::types::*;
use serde_json::{json, Value};

/// Graph export — serializes the graph to various formats for
/// external consumption (JSON, Graphviz DOT).
pub struct GraphExporter<'a> {
    engine: &'a GraphEngine,
}

impl<'a> GraphExporter<'a> {
    pub fn new(engine: &'a GraphEngine) -> Self {
        Self { engine }
    }

    /// Export graph to JSON format (nodes + edges arrays)
    pub fn to_json(&self) -> Value {
        let nodes: Vec<Value> = self
            .engine
            .all_nodes()
            .map(|n| {
                json!({
                    "id": n.node_id.to_string(),
                    "type": n.entity_type,
                    "label": n.display_label,
                    "trust_score": n.trust_score,
                    "risk_score": n.risk_score,
                    "is_suspicious": n.is_suspicious,
                    "properties": n.properties
                })
            })
            .collect();

        let edges: Vec<Value> = self
            .engine
            .all_edges()
            .iter()
            .map(|(from, to, edge)| {
                json!({
                    "from": from.to_string(),
                    "to": to.to_string(),
                    "type": edge.relationship_type,
                    "weight": edge.weight,
                    "confidence": edge.confidence,
                    "is_causal": edge.is_causal
                })
            })
            .collect();

        json!({
            "nodes": nodes,
            "edges": edges,
            "node_count": self.engine.node_count(),
            "edge_count": self.engine.edge_count()
        })
    }

    /// Export graph to Graphviz DOT format
    pub fn to_dot(&self) -> String {
        let mut dot = String::from("digraph SENTINEL {\n");
        dot.push_str("  rankdir=LR;\n");
        dot.push_str("  node [shape=box, style=filled];\n\n");

        for node in self.engine.all_nodes() {
            let color = match node.entity_type {
                EntityType::Asset => "#4EA84F",
                EntityType::Process => "#3B87D4",
                EntityType::File => "#E5B93A",
                EntityType::NetworkFlow => "#E07B30",
                EntityType::Identity => "#9B59B6",
                EntityType::Service => "#1ABC9C",
                _ => "#95A5A6",
            };

            let shape = if node.is_suspicious { "doubleoctagon" } else { "box" };

            dot.push_str(&format!(
                "  \"{}\" [label=\"{}\", fillcolor=\"{}\", shape={}];\n",
                node.node_id,
                node.display_label.replace('"', "\\\""),
                color,
                shape
            ));
        }

        dot.push('\n');

        for (from, to, edge) in self.engine.all_edges() {
            let style = if edge.is_causal { "bold" } else { "solid" };
            dot.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{:?}\", style={}];\n",
                from, to, edge.relationship_type, style
            ));
        }

        dot.push_str("}\n");
        dot
    }

    /// Export statistics about the graph
    pub fn statistics(&self) -> Value {
        let mut type_counts = std::collections::HashMap::new();
        for node in self.engine.all_nodes() {
            *type_counts
                .entry(format!("{:?}", node.entity_type))
                .or_insert(0u64) += 1;
        }

        let suspicious_count = self.engine.suspicious_nodes().len();

        json!({
            "total_nodes": self.engine.node_count(),
            "total_edges": self.engine.edge_count(),
            "node_types": type_counts,
            "suspicious_nodes": suspicious_count
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_json_export() {
        let mut engine = GraphEngine::new();
        let n1 = GraphNode::new(EntityType::Asset, Uuid::new_v4(), "host1".to_string());
        let n2 = GraphNode::new(EntityType::Process, Uuid::new_v4(), "bash".to_string());
        let id1 = n1.node_id;
        let id2 = n2.node_id;
        engine.add_node(n1).unwrap();
        engine.add_node(n2).unwrap();
        engine.add_edge(&id1, &id2, GraphEdge::new(RelationshipType::HostsProcess)).unwrap();

        let exporter = GraphExporter::new(&engine);
        let json = exporter.to_json();

        assert_eq!(json["node_count"], 2);
        assert_eq!(json["edge_count"], 1);
    }

    #[test]
    fn test_dot_export() {
        let mut engine = GraphEngine::new();
        let n1 = GraphNode::new(EntityType::Asset, Uuid::new_v4(), "host1".to_string());
        engine.add_node(n1).unwrap();

        let exporter = GraphExporter::new(&engine);
        let dot = exporter.to_dot();

        assert!(dot.starts_with("digraph SENTINEL"));
        assert!(dot.contains("host1"));
    }
}
