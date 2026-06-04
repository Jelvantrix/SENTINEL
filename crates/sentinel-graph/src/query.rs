use crate::engine::GraphEngine;
use crate::types::*;
use crate::error::Result;
use uuid::Uuid;
use std::collections::HashSet;

/// Graph query API — provides high-level query patterns over the graph.
pub struct GraphQuery<'a> {
    engine: &'a GraphEngine,
}

impl<'a> GraphQuery<'a> {
    pub fn new(engine: &'a GraphEngine) -> Self {
        Self { engine }
    }

    /// Find all paths between two nodes (up to max_depth)
    pub fn find_paths(
        &self,
        from: &Uuid,
        to: &Uuid,
        max_depth: u32,
    ) -> Result<Vec<Vec<Uuid>>> {
        let mut all_paths = Vec::new();
        let mut current_path = vec![*from];
        let mut visited = HashSet::new();
        visited.insert(*from);

        self.dfs_paths(from, to, max_depth, &mut current_path, &mut visited, &mut all_paths)?;

        Ok(all_paths)
    }

    fn dfs_paths(
        &self,
        current: &Uuid,
        target: &Uuid,
        remaining_depth: u32,
        current_path: &mut Vec<Uuid>,
        visited: &mut HashSet<Uuid>,
        all_paths: &mut Vec<Vec<Uuid>>,
    ) -> Result<()> {
        if current == target {
            all_paths.push(current_path.clone());
            return Ok(());
        }

        if remaining_depth == 0 {
            return Ok(());
        }

        let children = self.engine.children(current)?;
        for child in children {
            if !visited.contains(&child.node_id) {
                visited.insert(child.node_id);
                current_path.push(child.node_id);

                self.dfs_paths(
                    &child.node_id,
                    target,
                    remaining_depth - 1,
                    current_path,
                    visited,
                    all_paths,
                )?;

                current_path.pop();
                visited.remove(&child.node_id);
            }
        }

        Ok(())
    }

    /// Find nodes connected to a given entity type within N hops
    pub fn connected_by_type(
        &self,
        from: &Uuid,
        target_type: &EntityType,
        max_hops: u32,
    ) -> Result<Vec<&GraphNode>> {
        let traversal = self.engine.traverse(from, max_hops)?;
        Ok(traversal
            .nodes
            .iter()
            .filter(|n| &n.entity_type == target_type)
            .collect::<Vec<_>>()
            .into_iter()
            .map(|n| self.engine.get_node(&n.node_id))
            .filter_map(|r| r.ok())
            .collect())
    }

    /// Find the shortest path between two nodes
    pub fn shortest_path(&self, from: &Uuid, to: &Uuid) -> Result<Option<Vec<Uuid>>> {
        let paths = self.find_paths(from, to, 10)?;
        Ok(paths.into_iter().min_by_key(|p| p.len()))
    }

    /// Get all nodes at risk (suspicious or low trust)
    pub fn at_risk_nodes(&self) -> Vec<&GraphNode> {
        let mut nodes: Vec<&GraphNode> = self.engine.suspicious_nodes();

        // Also include nodes with low trust
        for node in self.engine.all_nodes() {
            if let Some(trust) = node.trust_score {
                if trust < 40 && !node.is_suspicious {
                    nodes.push(node);
                }
            }
        }

        nodes
    }

    /// Get subgraph around a node (ego graph)
    pub fn ego_graph(&self, center: &Uuid, radius: u32) -> Result<TraversalResult> {
        self.engine.traverse(center, radius)
    }

    /// Find all isolated nodes (no edges)
    pub fn isolated_nodes(&self) -> Vec<&GraphNode> {
        self.engine
            .all_nodes()
            .filter(|n| {
                self.engine.neighbors(&n.node_id)
                    .map(|neighbors| neighbors.is_empty())
                    .unwrap_or(true)
            })
            .collect()
    }

    /// Count nodes by entity type
    pub fn node_counts_by_type(&self) -> std::collections::HashMap<EntityType, usize> {
        let mut counts = std::collections::HashMap::new();
        for node in self.engine.all_nodes() {
            *counts.entry(node.entity_type.clone()).or_insert(0) += 1;
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_node(entity_type: EntityType, label: &str) -> GraphNode {
        GraphNode::new(entity_type, Uuid::new_v4(), label.to_string())
    }

    #[test]
    fn test_graph_query_at_risk() {
        let mut engine = GraphEngine::new();
        let node = make_node(EntityType::Process, "suspicious_proc");
        let id = node.node_id;
        engine.add_node(node).unwrap();
        engine.mark_suspicious(&id, true).unwrap();

        let query = GraphQuery::new(&engine);
        let at_risk = query.at_risk_nodes();
        assert_eq!(at_risk.len(), 1);
    }

    #[test]
    fn test_node_counts() {
        let mut engine = GraphEngine::new();
        engine.add_node(make_node(EntityType::Process, "p1")).unwrap();
        engine.add_node(make_node(EntityType::Process, "p2")).unwrap();
        engine.add_node(make_node(EntityType::Asset, "a1")).unwrap();

        let query = GraphQuery::new(&engine);
        let counts = query.node_counts_by_type();
        assert_eq!(counts.get(&EntityType::Process), Some(&2));
        assert_eq!(counts.get(&EntityType::Asset), Some(&1));
    }
}
