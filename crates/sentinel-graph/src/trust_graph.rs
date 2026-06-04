use crate::engine::GraphEngine;
use crate::types::*;
use crate::error::Result;
use uuid::Uuid;

/// Trust graph management — tracks and propagates trust scores through
/// the entity relationship graph.
pub struct TrustGraph<'a> {
    engine: &'a mut GraphEngine,
}

impl<'a> TrustGraph<'a> {
    pub fn new(engine: &'a mut GraphEngine) -> Self {
        Self { engine }
    }

    /// Set trust score for a node
    pub fn set_trust(&mut self, node_id: &Uuid, trust: u8) -> Result<()> {
        let node = self.engine.get_node_mut(node_id)?;
        node.trust_score = Some(trust);
        Ok(())
    }

    /// Set risk score for a node
    pub fn set_risk(&mut self, node_id: &Uuid, risk: f32) -> Result<()> {
        let node = self.engine.get_node_mut(node_id)?;
        node.risk_score = Some(risk);
        Ok(())
    }

    /// Propagate low trust from a compromised node to connected nodes.
    /// Uses dampened propagation: each hop reduces the trust impact by a factor.
    pub fn propagate_trust(
        &mut self,
        source: &Uuid,
        trust_reduction: u8,
        max_hops: u32,
        damping_factor: f64,
    ) -> Result<Vec<Uuid>> {
        let traversal = self.engine.traverse(source, max_hops)?;
        let mut affected = Vec::new();

        for (depth_idx, node) in traversal.nodes.iter().enumerate() {
            if node.node_id == *source {
                continue;
            }

            let damped_reduction =
                (trust_reduction as f64 * damping_factor.powi(depth_idx as i32)) as u8;

            if damped_reduction == 0 {
                continue;
            }

            if let Ok(n) = self.engine.get_node_mut(&node.node_id) {
                let current_trust = n.trust_score.unwrap_or(100);
                n.trust_score = Some(current_trust.saturating_sub(damped_reduction));
                affected.push(node.node_id);
            }
        }

        Ok(affected)
    }

    /// Get all nodes below a trust threshold
    pub fn low_trust_nodes(&self, threshold: u8) -> Vec<&GraphNode> {
        self.engine
            .all_nodes()
            .filter(|n| n.trust_score.map(|t| t < threshold).unwrap_or(false))
            .collect()
    }

    /// Get all nodes above a risk threshold
    pub fn high_risk_nodes(&self, threshold: f32) -> Vec<&GraphNode> {
        self.engine
            .all_nodes()
            .filter(|n| n.risk_score.map(|r| r > threshold).unwrap_or(false))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_node(label: &str) -> GraphNode {
        GraphNode::new(EntityType::Asset, Uuid::new_v4(), label.to_string())
    }

    #[test]
    fn test_trust_propagation() {
        let mut engine = GraphEngine::new();

        let n1 = make_node("compromised");
        let n2 = make_node("neighbor1");
        let n3 = make_node("neighbor2");

        let id1 = n1.node_id;
        let id2 = n2.node_id;
        let id3 = n3.node_id;

        engine.add_node(n1).unwrap();
        engine.add_node(n2).unwrap();
        engine.add_node(n3).unwrap();

        engine.add_edge(&id1, &id2, GraphEdge::new(RelationshipType::ConnectsTo)).unwrap();
        engine.add_edge(&id2, &id3, GraphEdge::new(RelationshipType::ConnectsTo)).unwrap();

        let mut trust_graph = TrustGraph::new(&mut engine);
        trust_graph.set_trust(&id1, 20).unwrap();
        trust_graph.set_trust(&id2, 100).unwrap();
        trust_graph.set_trust(&id3, 100).unwrap();

        let affected = trust_graph.propagate_trust(&id1, 30, 2, 0.5).unwrap();
        assert!(!affected.is_empty());

        let low = trust_graph.low_trust_nodes(50);
        assert!(!low.is_empty());
    }
}
