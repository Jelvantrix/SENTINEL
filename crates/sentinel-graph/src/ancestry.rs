use crate::engine::GraphEngine;
use crate::types::*;
use crate::error::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Process ancestry specialization — builds and analyzes process trees
/// with anomaly detection for suspicious parent-child relationships.
pub struct AncestryAnalyzer<'a> {
    engine: &'a GraphEngine,
}

/// A node in the ancestry tree with depth and anomaly annotations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AncestryNode {
    pub node_id: Uuid,
    pub label: String,
    pub depth: usize,
    pub children: Vec<AncestryNode>,
    pub is_suspicious: bool,
    pub anomaly_reason: Option<String>,
}

/// Result of ancestry analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AncestryAnalysis {
    pub root: AncestryNode,
    pub total_depth: usize,
    pub anomalies: Vec<AncestryAnomaly>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AncestryAnomaly {
    pub parent_label: String,
    pub child_label: String,
    pub anomaly_type: AncestryAnomalyType,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AncestryAnomalyType {
    UnexpectedParent,
    DeepAncestry,
    PrivilegeEscalation,
    InterpreterSpawn,
    TempExecution,
}

/// Known suspicious parent-child process relationships
const SUSPICIOUS_SPAWNS: &[(&str, &[&str])] = &[
    ("winword.exe", &["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe"]),
    ("excel.exe", &["cmd.exe", "powershell.exe", "wscript.exe"]),
    ("outlook.exe", &["cmd.exe", "powershell.exe"]),
    ("services.exe", &["cmd.exe", "powershell.exe"]),
    ("wmiprvse.exe", &["powershell.exe", "cmd.exe"]),
    ("svchost.exe", &["cmd.exe", "powershell.exe"]),
];

impl<'a> AncestryAnalyzer<'a> {
    pub fn new(engine: &'a GraphEngine) -> Self {
        Self { engine }
    }

    /// Build the full ancestry tree for a process node
    pub fn build_ancestry_tree(&self, process_id: &Uuid) -> Result<AncestryNode> {
        let _node = self.engine.get_node(process_id)?;
        self.build_tree_recursive(process_id, 0, &mut std::collections::HashSet::new())
    }

    fn build_tree_recursive(
        &self,
        node_id: &Uuid,
        depth: usize,
        visited: &mut std::collections::HashSet<Uuid>,
    ) -> Result<AncestryNode> {
        if visited.contains(node_id) {
            let node = self.engine.get_node(node_id)?;
            return Ok(AncestryNode {
                node_id: *node_id,
                label: node.display_label.clone(),
                depth,
                children: Vec::new(),
                is_suspicious: false,
                anomaly_reason: Some("Cycle detected".to_string()),
            });
        }

        visited.insert(*node_id);
        let node = self.engine.get_node(node_id)?;

        let child_ids: Vec<Uuid> = self
            .engine
            .children(node_id)?
            .iter()
            .filter(|c| c.entity_type == EntityType::Process)
            .map(|c| c.node_id)
            .collect();

        let mut children = Vec::new();
        for child_id in child_ids {
            if let Ok(child_tree) = self.build_tree_recursive(&child_id, depth + 1, visited) {
                children.push(child_tree);
            }
        }

        Ok(AncestryNode {
            node_id: *node_id,
            label: node.display_label.clone(),
            depth,
            children,
            is_suspicious: node.is_suspicious,
            anomaly_reason: None,
        })
    }

    /// Detect anomalies in a process ancestry chain
    pub fn detect_anomalies(&self, process_id: &Uuid) -> Result<Vec<AncestryAnomaly>> {
        let chain = self.engine.ancestry_chain(process_id)?;
        let mut anomalies = Vec::new();

        // Check ancestry depth
        if chain.len() > 15 {
            anomalies.push(AncestryAnomaly {
                parent_label: chain.last().map(|n| n.display_label.clone()).unwrap_or_default(),
                child_label: chain.first().map(|n| n.display_label.clone()).unwrap_or_default(),
                anomaly_type: AncestryAnomalyType::DeepAncestry,
                description: format!(
                    "Unusually deep ancestry chain: {} levels",
                    chain.len()
                ),
            });
        }

        // Check for suspicious parent-child relationships
        for window in chain.windows(2) {
            let child = &window[0];
            let parent = &window[1];

            let child_exe = Self::extract_exe(&child.display_label);
            let parent_exe = Self::extract_exe(&parent.display_label);

            // Known suspicious spawns
            for (sus_parent, sus_children) in SUSPICIOUS_SPAWNS {
                if parent_exe.to_lowercase().ends_with(sus_parent) {
                    for sus_child in *sus_children {
                        if child_exe.to_lowercase().ends_with(sus_child) {
                            anomalies.push(AncestryAnomaly {
                                parent_label: parent.display_label.clone(),
                                child_label: child.display_label.clone(),
                                anomaly_type: AncestryAnomalyType::UnexpectedParent,
                                description: format!(
                                    "{} spawned by {} — known attack pattern",
                                    sus_child, sus_parent
                                ),
                            });
                        }
                    }
                }
            }

            // Execution from temp directories
            if child_exe.contains("/tmp/") || child_exe.contains("/dev/shm/") || child_exe.contains("\\Temp\\") {
                anomalies.push(AncestryAnomaly {
                    parent_label: parent.display_label.clone(),
                    child_label: child.display_label.clone(),
                    anomaly_type: AncestryAnomalyType::TempExecution,
                    description: format!(
                        "Process executing from temp directory: {}",
                        child_exe
                    ),
                });
            }
        }

        Ok(anomalies)
    }

    fn extract_exe(label: &str) -> &str {
        // Labels are typically "executable (PID N)"
        label.split(" (PID").next().unwrap_or(label).trim()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_proc_node(label: &str) -> GraphNode {
        GraphNode::new(EntityType::Process, Uuid::new_v4(), label.to_string())
    }

    #[test]
    fn test_ancestry_tree() {
        let mut engine = GraphEngine::new();

        let init = make_proc_node("init (PID 1)");
        let bash = make_proc_node("bash (PID 100)");
        let curl = make_proc_node("curl (PID 101)");

        let init_id = init.node_id;
        let bash_id = bash.node_id;
        let curl_id = curl.node_id;

        engine.add_node(init).unwrap();
        engine.add_node(bash).unwrap();
        engine.add_node(curl).unwrap();

        engine.add_edge(&init_id, &bash_id, GraphEdge::new(RelationshipType::Spawns)).unwrap();
        engine.add_edge(&bash_id, &curl_id, GraphEdge::new(RelationshipType::Spawns)).unwrap();

        let analyzer = AncestryAnalyzer::new(&engine);
        let tree = analyzer.build_ancestry_tree(&init_id).unwrap();

        assert_eq!(tree.depth, 0);
        assert_eq!(tree.children.len(), 1);
        assert_eq!(tree.children[0].children.len(), 1);
    }
}
