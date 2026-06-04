//! Attack path analysis — find shortest paths an attacker could take through your infrastructure.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A node in the attack graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackNode {
    /// Node ID.
    pub id: String,
    /// Node type.
    pub node_type: NodeType,
    /// Compromise difficulty (0-10, lower = easier).
    pub difficulty: u32,
    /// Value to attacker (0-10, higher = more valuable).
    pub value: u32,
    /// Current security controls.
    pub controls: Vec<String>,
}

/// Types of nodes in the attack graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NodeType {
    /// Entry point (internet-facing).
    EntryPoint,
    /// Workstation.
    Workstation,
    /// Server.
    Server,
    /// Database.
    Database,
    /// Domain controller.
    DomainController,
    /// Network device.
    NetworkDevice,
    /// Cloud service.
    CloudService,
    /// Crown jewel (highest value target).
    CrownJewel,
}

/// An edge (potential attack path) between nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackEdge {
    /// Source node.
    pub from: String,
    /// Target node.
    pub to: String,
    /// Technique used.
    pub technique: String,
    /// Probability of success (0-1).
    pub success_probability: f64,
    /// Stealth level (0-10, higher = stealthier).
    pub stealth: u32,
}

/// Attack path analysis result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPath {
    /// Path nodes in order.
    pub nodes: Vec<String>,
    /// Total difficulty.
    pub total_difficulty: u32,
    /// Overall success probability.
    pub success_probability: f64,
    /// Techniques required.
    pub techniques: Vec<String>,
    /// Weakest link in the path.
    pub weakest_link: Option<String>,
}

/// Attack graph analyzer.
pub struct AttackGraphAnalyzer {
    nodes: HashMap<String, AttackNode>,
    edges: Vec<AttackEdge>,
}

impl AttackGraphAnalyzer {
    /// Create a new analyzer.
    pub fn new() -> Self {
        Self { nodes: HashMap::new(), edges: Vec::new() }
    }

    /// Add a node.
    pub fn add_node(&mut self, node: AttackNode) {
        self.nodes.insert(node.id.clone(), node);
    }

    /// Add an edge.
    pub fn add_edge(&mut self, edge: AttackEdge) {
        self.edges.push(edge);
    }

    /// Find all paths from entry points to crown jewels.
    pub fn find_attack_paths(&self) -> Vec<AttackPath> {
        let entry_points: Vec<&String> = self.nodes.iter()
            .filter(|(_, n)| n.node_type == NodeType::EntryPoint)
            .map(|(id, _)| id)
            .collect();
        let targets: Vec<&String> = self.nodes.iter()
            .filter(|(_, n)| n.node_type == NodeType::CrownJewel || n.node_type == NodeType::DomainController)
            .map(|(id, _)| id)
            .collect();

        let mut all_paths = Vec::new();
        for entry in &entry_points {
            for target in &targets {
                let mut visited = Vec::new();
                let mut paths = Vec::new();
                self.dfs(entry, target, &mut visited, &mut paths);
                all_paths.extend(paths);
            }
        }

        all_paths.sort_by(|a, b| a.total_difficulty.cmp(&b.total_difficulty));
        all_paths
    }

    fn dfs(&self, current: &str, target: &str, visited: &mut Vec<String>, results: &mut Vec<AttackPath>) {
        visited.push(current.to_string());

        if current == target {
            let total_diff: u32 = visited.iter()
                .filter_map(|id| self.nodes.get(id))
                .map(|n| n.difficulty)
                .sum();
            let techniques: Vec<String> = visited.windows(2)
                .filter_map(|w| self.edges.iter().find(|e| e.from == w[0] && e.to == w[1]))
                .map(|e| e.technique.clone())
                .collect();
            let prob: f64 = visited.windows(2)
                .filter_map(|w| self.edges.iter().find(|e| e.from == w[0] && e.to == w[1]))
                .map(|e| e.success_probability)
                .product::<f64>().max(0.01);

            let weakest = visited.iter()
                .filter_map(|id| self.nodes.get(id))
                .min_by_key(|n| n.difficulty)
                .map(|n| n.id.clone());

            results.push(AttackPath {
                nodes: visited.clone(), total_difficulty: total_diff,
                success_probability: prob, techniques, weakest_link: weakest,
            });
        } else {
            let neighbors: Vec<String> = self.edges.iter()
                .filter(|e| e.from == current && !visited.contains(&e.to))
                .map(|e| e.to.clone())
                .collect();
            for next in neighbors {
                self.dfs(&next, target, visited, results);
            }
        }
        visited.pop();
    }

    /// Node count.
    pub fn node_count(&self) -> usize { self.nodes.len() }
}

impl Default for AttackGraphAnalyzer {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attack_path() {
        let mut analyzer = AttackGraphAnalyzer::new();
        analyzer.add_node(AttackNode { id: "web".into(), node_type: NodeType::EntryPoint, difficulty: 3, value: 2, controls: vec!["WAF".into()] });
        analyzer.add_node(AttackNode { id: "app".into(), node_type: NodeType::Server, difficulty: 5, value: 5, controls: vec![] });
        analyzer.add_node(AttackNode { id: "db".into(), node_type: NodeType::CrownJewel, difficulty: 7, value: 10, controls: vec!["FW".into()] });

        analyzer.add_edge(AttackEdge { from: "web".into(), to: "app".into(), technique: "SQLi".into(), success_probability: 0.6, stealth: 5 });
        analyzer.add_edge(AttackEdge { from: "app".into(), to: "db".into(), technique: "Credential Reuse".into(), success_probability: 0.4, stealth: 7 });

        let paths = analyzer.find_attack_paths();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].nodes.len(), 3);
    }
}
