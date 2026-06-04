//! Blast radius calculator — assess impact of entity compromise.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastRadius {
    pub compromised_entity: String,
    pub reachable_entities: Vec<ReachableEntity>,
    pub total_reachable: usize,
    pub critical_reachable: usize,
    pub risk_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachableEntity {
    pub entity_id: String,
    pub entity_type: String,
    pub hop_distance: u32,
    pub access_type: String,
    pub criticality: Criticality,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Criticality { Critical, High, Medium, Low }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachabilityPath {
    pub from: String,
    pub to: String,
    pub path: Vec<String>,
    pub access_chain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastRadiusDelta {
    pub before: f64,
    pub after: f64,
    pub reduction_percentage: f64,
    pub description: String,
}

pub struct BlastRadiusCalculator {
    adjacency: HashMap<String, Vec<(String, String)>>,
    criticality: HashMap<String, Criticality>,
}

impl BlastRadiusCalculator {
    pub fn new() -> Self {
        Self { adjacency: HashMap::new(), criticality: HashMap::new() }
    }

    pub fn add_edge(&mut self, from: &str, to: &str, access_type: &str) {
        self.adjacency.entry(from.to_string()).or_default()
            .push((to.to_string(), access_type.to_string()));
    }

    pub fn set_criticality(&mut self, entity: &str, crit: Criticality) {
        self.criticality.insert(entity.to_string(), crit);
    }

    pub fn calculate(&self, compromised: &str) -> BlastRadius {
        let mut visited = HashSet::new();
        let mut reachable = Vec::new();
        let mut queue = vec![(compromised.to_string(), 0u32, "initial".to_string())];
        visited.insert(compromised.to_string());

        while let Some((entity, distance, access)) = queue.pop() {
            if entity != compromised {
                let crit = self.criticality.get(&entity).cloned().unwrap_or(Criticality::Low);
                reachable.push(ReachableEntity {
                    entity_id: entity.clone(),
                    entity_type: "unknown".to_string(),
                    hop_distance: distance,
                    access_type: access,
                    criticality: crit,
                });
            }
            if let Some(neighbors) = self.adjacency.get(&entity) {
                for (neighbor, acc_type) in neighbors {
                    if !visited.contains(neighbor) {
                        visited.insert(neighbor.clone());
                        queue.push((neighbor.clone(), distance + 1, acc_type.clone()));
                    }
                }
            }
        }

        let critical_count = reachable.iter().filter(|r| r.criticality == Criticality::Critical).count();
        let risk = (reachable.len() as f64 * 0.3 + critical_count as f64 * 2.0).min(10.0);

        BlastRadius {
            compromised_entity: compromised.to_string(),
            total_reachable: reachable.len(),
            critical_reachable: critical_count,
            risk_score: risk,
            reachable_entities: reachable,
        }
    }
}

impl Default for BlastRadiusCalculator {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blast_radius() {
        let mut calc = BlastRadiusCalculator::new();
        calc.add_edge("workstation1", "fileserver", "smb");
        calc.add_edge("workstation1", "dc1", "ldap");
        calc.add_edge("dc1", "database", "sql");
        calc.set_criticality("dc1", Criticality::Critical);
        calc.set_criticality("database", Criticality::Critical);

        let radius = calc.calculate("workstation1");
        assert_eq!(radius.total_reachable, 3);
        assert_eq!(radius.critical_reachable, 2);
        assert!(radius.risk_score > 0.0);
    }
}
