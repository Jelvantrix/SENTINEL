use crate::error::{GraphError, Result};
use crate::types::*;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use petgraph::Direction;
use std::collections::HashMap;
use uuid::Uuid;

/// The SENTINEL graph engine — wraps Petgraph for bidirectional traversal,
/// path algorithms, and serializable state. Core reasoning substrate (P4).
pub struct GraphEngine {
    graph: DiGraph<GraphNode, GraphEdge>,
    node_index: HashMap<Uuid, NodeIndex>,
}

impl GraphEngine {
    pub fn new() -> Self {
        Self {
            graph: DiGraph::new(),
            node_index: HashMap::new(),
        }
    }

    /// Add a node to the graph. Returns the node's UUID.
    pub fn add_node(&mut self, node: GraphNode) -> Result<Uuid> {
        let id = node.node_id;
        if self.node_index.contains_key(&id) {
            return Err(GraphError::DuplicateNode(id.to_string()));
        }
        let idx = self.graph.add_node(node);
        self.node_index.insert(id, idx);
        Ok(id)
    }

    /// Add a directed edge between two nodes
    pub fn add_edge(&mut self, from: &Uuid, to: &Uuid, edge: GraphEdge) -> Result<Uuid> {
        let from_idx = self
            .node_index
            .get(from)
            .ok_or_else(|| GraphError::NodeNotFound(from.to_string()))?;
        let to_idx = self
            .node_index
            .get(to)
            .ok_or_else(|| GraphError::NodeNotFound(to.to_string()))?;

        let edge_id = edge.edge_id;
        self.graph.add_edge(*from_idx, *to_idx, edge);
        Ok(edge_id)
    }

    /// Get a node by its UUID
    pub fn get_node(&self, id: &Uuid) -> Result<&GraphNode> {
        let idx = self
            .node_index
            .get(id)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))?;
        self.graph
            .node_weight(*idx)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))
    }

    /// Get mutable reference to a node
    pub fn get_node_mut(&mut self, id: &Uuid) -> Result<&mut GraphNode> {
        let idx = self
            .node_index
            .get(id)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))?;
        self.graph
            .node_weight_mut(*idx)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))
    }

    /// Get all neighbors of a node (both directions)
    pub fn neighbors(&self, id: &Uuid) -> Result<Vec<&GraphNode>> {
        let idx = self
            .node_index
            .get(id)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))?;

        let mut neighbors = Vec::new();
        for neighbor_idx in self.graph.neighbors_undirected(*idx) {
            if let Some(node) = self.graph.node_weight(neighbor_idx) {
                neighbors.push(node);
            }
        }
        Ok(neighbors)
    }

    /// Get children (outgoing edges) of a node
    pub fn children(&self, id: &Uuid) -> Result<Vec<&GraphNode>> {
        let idx = self
            .node_index
            .get(id)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))?;

        let mut children = Vec::new();
        for edge in self.graph.edges_directed(*idx, Direction::Outgoing) {
            if let Some(node) = self.graph.node_weight(edge.target()) {
                children.push(node);
            }
        }
        Ok(children)
    }

    /// Get parents (incoming edges) of a node
    pub fn parents(&self, id: &Uuid) -> Result<Vec<&GraphNode>> {
        let idx = self
            .node_index
            .get(id)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))?;

        let mut parents = Vec::new();
        for edge in self.graph.edges_directed(*idx, Direction::Incoming) {
            if let Some(node) = self.graph.node_weight(edge.source()) {
                parents.push(node);
            }
        }
        Ok(parents)
    }

    /// Get edges between two nodes
    pub fn edges_between(&self, from: &Uuid, to: &Uuid) -> Result<Vec<&GraphEdge>> {
        let from_idx = self
            .node_index
            .get(from)
            .ok_or_else(|| GraphError::NodeNotFound(from.to_string()))?;
        let to_idx = self
            .node_index
            .get(to)
            .ok_or_else(|| GraphError::NodeNotFound(to.to_string()))?;

        let edges: Vec<&GraphEdge> = self
            .graph
            .edges_directed(*from_idx, Direction::Outgoing)
            .filter(|e| e.target() == *to_idx)
            .map(|e| e.weight())
            .collect();

        Ok(edges)
    }

    /// Traverse the graph from a starting node up to a given depth (BFS)
    pub fn traverse(&self, start: &Uuid, max_depth: u32) -> Result<TraversalResult> {
        let start_idx = self
            .node_index
            .get(start)
            .ok_or_else(|| GraphError::NodeNotFound(start.to_string()))?;

        let mut visited = HashMap::new();
        let mut queue = std::collections::VecDeque::new();
        let mut result_nodes = Vec::new();
        let mut result_edges = Vec::new();

        queue.push_back((*start_idx, 0u32));
        visited.insert(*start_idx, 0u32);

        while let Some((current_idx, depth)) = queue.pop_front() {
            if let Some(node) = self.graph.node_weight(current_idx) {
                result_nodes.push(node.clone());
            }

            if depth >= max_depth {
                continue;
            }

            for edge_ref in self.graph.edges(current_idx) {
                let target = edge_ref.target();
                let edge = edge_ref.weight();

                if let (Some(from_node), Some(to_node)) = (
                    self.graph.node_weight(current_idx),
                    self.graph.node_weight(target),
                ) {
                    result_edges.push((from_node.node_id, to_node.node_id, edge.clone()));
                }

                if let std::collections::hash_map::Entry::Vacant(e) = visited.entry(target) {
                    e.insert(depth + 1);
                    queue.push_back((target, depth + 1));
                }
            }
        }

        Ok(TraversalResult {
            nodes: result_nodes,
            edges: result_edges,
            depth: max_depth,
        })
    }

    /// Build process ancestry chain (walk up SPAWNED_BY edges)
    pub fn ancestry_chain(&self, process_id: &Uuid) -> Result<Vec<&GraphNode>> {
        let mut chain = Vec::new();
        let mut current = *process_id;
        let mut visited = std::collections::HashSet::new();

        loop {
            visited.insert(current);
            let node = self.get_node(&current)?;
            chain.push(node);

            let parents = self.parents(&current)?;
            let spawner = parents
                .iter()
                .find(|p| p.entity_type == EntityType::Process);

            match spawner {
                Some(parent) if !visited.contains(&parent.node_id) => {
                    current = parent.node_id;
                }
                _ => break,
            }
        }

        Ok(chain)
    }

    /// Get all nodes of a specific entity type
    pub fn nodes_by_type(&self, entity_type: &EntityType) -> Vec<&GraphNode> {
        self.graph
            .node_weights()
            .filter(|n| &n.entity_type == entity_type)
            .collect()
    }

    /// Total number of nodes
    pub fn node_count(&self) -> usize {
        self.graph.node_count()
    }

    /// Total number of edges
    pub fn edge_count(&self) -> usize {
        self.graph.edge_count()
    }

    /// Remove a node and all its edges
    pub fn remove_node(&mut self, id: &Uuid) -> Result<GraphNode> {
        let idx = self
            .node_index
            .remove(id)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))?;
        self.graph
            .remove_node(idx)
            .ok_or_else(|| GraphError::NodeNotFound(id.to_string()))
    }

    /// Mark a node as suspicious
    pub fn mark_suspicious(&mut self, id: &Uuid, suspicious: bool) -> Result<()> {
        let node = self.get_node_mut(id)?;
        node.is_suspicious = suspicious;
        Ok(())
    }

    /// Get all suspicious nodes
    pub fn suspicious_nodes(&self) -> Vec<&GraphNode> {
        self.graph
            .node_weights()
            .filter(|n| n.is_suspicious)
            .collect()
    }

    /// Iterate over all nodes
    pub fn all_nodes(&self) -> impl Iterator<Item = &GraphNode> {
        self.graph.node_weights()
    }

    /// Iterate over all edges with their source and target node IDs
    pub fn all_edges(&self) -> Vec<(Uuid, Uuid, &GraphEdge)> {
        self.graph
            .edge_indices()
            .filter_map(|ei| {
                let (src_idx, tgt_idx) = self.graph.edge_endpoints(ei)?;
                let src = self.graph.node_weight(src_idx)?;
                let tgt = self.graph.node_weight(tgt_idx)?;
                let edge = self.graph.edge_weight(ei)?;
                Some((src.node_id, tgt.node_id, edge))
            })
            .collect()
    }
}

impl Default for GraphEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_process_node(label: &str) -> GraphNode {
        GraphNode::new(EntityType::Process, Uuid::new_v4(), label.to_string())
    }

    fn make_asset_node(label: &str) -> GraphNode {
        GraphNode::new(EntityType::Asset, Uuid::new_v4(), label.to_string())
    }

    #[test]
    fn test_add_nodes_and_edges() {
        let mut engine = GraphEngine::new();

        let parent = make_process_node("bash");
        let child = make_process_node("curl");
        let parent_id = parent.node_id;
        let child_id = child.node_id;

        engine.add_node(parent).unwrap();
        engine.add_node(child).unwrap();

        let edge = GraphEdge::new(RelationshipType::Spawns).causal();
        engine.add_edge(&parent_id, &child_id, edge).unwrap();

        assert_eq!(engine.node_count(), 2);
        assert_eq!(engine.edge_count(), 1);
    }

    #[test]
    fn test_duplicate_node_rejected() {
        let mut engine = GraphEngine::new();
        let node = make_process_node("test");
        let id = node.node_id;
        let node2 = GraphNode {
            node_id: id,
            ..make_process_node("test2")
        };

        engine.add_node(node).unwrap();
        assert!(engine.add_node(node2).is_err());
    }

    #[test]
    fn test_children_and_parents() {
        let mut engine = GraphEngine::new();

        let root = make_process_node("init");
        let child1 = make_process_node("sshd");
        let child2 = make_process_node("bash");
        let root_id = root.node_id;
        let child1_id = child1.node_id;
        let child2_id = child2.node_id;

        engine.add_node(root).unwrap();
        engine.add_node(child1).unwrap();
        engine.add_node(child2).unwrap();

        engine
            .add_edge(
                &root_id,
                &child1_id,
                GraphEdge::new(RelationshipType::Spawns),
            )
            .unwrap();
        engine
            .add_edge(
                &root_id,
                &child2_id,
                GraphEdge::new(RelationshipType::Spawns),
            )
            .unwrap();

        let children = engine.children(&root_id).unwrap();
        assert_eq!(children.len(), 2);

        let parents = engine.parents(&child1_id).unwrap();
        assert_eq!(parents.len(), 1);
        assert_eq!(parents[0].display_label, "init");
    }

    #[test]
    fn test_traversal() {
        let mut engine = GraphEngine::new();

        let n1 = make_process_node("root");
        let n2 = make_process_node("child");
        let n3 = make_process_node("grandchild");
        let id1 = n1.node_id;
        let id2 = n2.node_id;
        let id3 = n3.node_id;

        engine.add_node(n1).unwrap();
        engine.add_node(n2).unwrap();
        engine.add_node(n3).unwrap();
        engine
            .add_edge(&id1, &id2, GraphEdge::new(RelationshipType::Spawns))
            .unwrap();
        engine
            .add_edge(&id2, &id3, GraphEdge::new(RelationshipType::Spawns))
            .unwrap();

        let result = engine.traverse(&id1, 2).unwrap();
        assert_eq!(result.nodes.len(), 3);
        assert_eq!(result.edges.len(), 2);
    }

    #[test]
    fn test_nodes_by_type() {
        let mut engine = GraphEngine::new();
        engine.add_node(make_process_node("proc1")).unwrap();
        engine.add_node(make_process_node("proc2")).unwrap();
        engine.add_node(make_asset_node("asset1")).unwrap();

        let processes = engine.nodes_by_type(&EntityType::Process);
        assert_eq!(processes.len(), 2);

        let assets = engine.nodes_by_type(&EntityType::Asset);
        assert_eq!(assets.len(), 1);
    }

    #[test]
    fn test_suspicious_marking() {
        let mut engine = GraphEngine::new();
        let node = make_process_node("malware.exe");
        let id = node.node_id;
        engine.add_node(node).unwrap();

        engine.mark_suspicious(&id, true).unwrap();
        let suspicious = engine.suspicious_nodes();
        assert_eq!(suspicious.len(), 1);
        assert_eq!(suspicious[0].display_label, "malware.exe");
    }
}
