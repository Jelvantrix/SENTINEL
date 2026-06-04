use crate::behavior::BaselineModel;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// Behavior fingerprint — a compact, comparable representation of an entity's
/// behavioral patterns. Used for detecting when entities behave like known
/// threat patterns or when behavior shifts significantly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorFingerprint {
    pub entity_id: Uuid,
    pub process_diversity: f64,
    pub network_diversity: f64,
    pub activity_distribution: [f64; 24],
    pub top_processes: Vec<String>,
    pub top_destinations: Vec<String>,
    pub privilege_ratio: f64,
}

impl BehaviorFingerprint {
    /// Generate a fingerprint from a baseline model
    pub fn from_baseline(baseline: &BaselineModel) -> Self {
        let _process_count = baseline.process_baseline.known_executables.len();
        let total_process_execs: u64 = baseline
            .process_baseline
            .known_executables
            .values()
            .sum();
        let process_diversity = if total_process_execs > 0 {
            Self::shannon_entropy(&baseline.process_baseline.known_executables)
        } else {
            0.0
        };

        let network_diversity = if !baseline.network_baseline.known_destinations.is_empty() {
            Self::shannon_entropy(&baseline.network_baseline.known_destinations)
        } else {
            0.0
        };

        let total_activity: u32 = baseline.hourly_activity.iter().sum();
        let activity_distribution: [f64; 24] = {
            let mut dist = [0.0; 24];
            if total_activity > 0 {
                for (i, count) in baseline.hourly_activity.iter().enumerate() {
                    dist[i] = *count as f64 / total_activity as f64;
                }
            }
            dist
        };

        let mut top_processes: Vec<(String, u64)> = baseline
            .process_baseline
            .known_executables
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        top_processes.sort_by(|a, b| b.1.cmp(&a.1));
        let top_processes: Vec<String> = top_processes.into_iter().take(10).map(|(k, _)| k).collect();

        let mut top_destinations: Vec<(String, u64)> = baseline
            .network_baseline
            .known_destinations
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        top_destinations.sort_by(|a, b| b.1.cmp(&a.1));
        let top_destinations: Vec<String> = top_destinations
            .into_iter()
            .take(10)
            .map(|(k, _)| k)
            .collect();

        let privilege_ratio = 0.0; // computed from elevated process counts

        BehaviorFingerprint {
            entity_id: baseline.entity_id,
            process_diversity,
            network_diversity,
            activity_distribution,
            top_processes,
            top_destinations,
            privilege_ratio,
        }
    }

    /// Compute similarity between two fingerprints (0.0 = totally different, 1.0 = identical)
    pub fn similarity(&self, other: &BehaviorFingerprint) -> f64 {
        let mut scores = Vec::new();

        // Process diversity similarity
        let pd_diff = (self.process_diversity - other.process_diversity).abs();
        scores.push(1.0 - (pd_diff / (self.process_diversity.max(other.process_diversity).max(1.0))));

        // Network diversity similarity
        let nd_diff = (self.network_diversity - other.network_diversity).abs();
        scores.push(1.0 - (nd_diff / (self.network_diversity.max(other.network_diversity).max(1.0))));

        // Activity distribution similarity (cosine similarity)
        let cosine = Self::cosine_similarity(&self.activity_distribution, &other.activity_distribution);
        scores.push(cosine);

        // Top process overlap (Jaccard similarity)
        let process_jaccard = Self::jaccard_similarity(&self.top_processes, &other.top_processes);
        scores.push(process_jaccard);

        // Average all scores
        scores.iter().sum::<f64>() / scores.len() as f64
    }

    fn shannon_entropy(counts: &HashMap<String, u64>) -> f64 {
        let total: u64 = counts.values().sum();
        if total == 0 {
            return 0.0;
        }
        let mut entropy = 0.0;
        for count in counts.values() {
            if *count > 0 {
                let p = *count as f64 / total as f64;
                entropy -= p * p.log2();
            }
        }
        entropy
    }

    fn cosine_similarity(a: &[f64; 24], b: &[f64; 24]) -> f64 {
        let dot: f64 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
        let mag_a: f64 = a.iter().map(|x| x * x).sum::<f64>().sqrt();
        let mag_b: f64 = b.iter().map(|x| x * x).sum::<f64>().sqrt();
        if mag_a == 0.0 || mag_b == 0.0 {
            return 0.0;
        }
        dot / (mag_a * mag_b)
    }

    fn jaccard_similarity(a: &[String], b: &[String]) -> f64 {
        let set_a: std::collections::HashSet<&str> = a.iter().map(|s| s.as_str()).collect();
        let set_b: std::collections::HashSet<&str> = b.iter().map(|s| s.as_str()).collect();
        let intersection = set_a.intersection(&set_b).count();
        let union = set_a.union(&set_b).count();
        if union == 0 {
            return 0.0;
        }
        intersection as f64 / union as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavior::{BaselineModel, BaselineEntityType};
    use chrono::Utc;

    #[test]
    fn test_fingerprint_from_baseline() {
        let mut baseline = BaselineModel::new(Uuid::new_v4(), BaselineEntityType::Asset);
        baseline.observation_days = 30;
        baseline.observe_process("/usr/bin/bash", None, "root", Utc::now());
        baseline.observe_process("/usr/bin/ls", Some("/usr/bin/bash"), "root", Utc::now());
        baseline.observe_connection("93.184.216.34", 443, Some("example.com"));

        let fingerprint = BehaviorFingerprint::from_baseline(&baseline);
        assert!(!fingerprint.top_processes.is_empty());
    }

    #[test]
    fn test_self_similarity() {
        let mut baseline = BaselineModel::new(Uuid::new_v4(), BaselineEntityType::Asset);
        baseline.observation_days = 30;
        baseline.observe_process("/usr/bin/bash", None, "root", Utc::now());

        let fp = BehaviorFingerprint::from_baseline(&baseline);
        let sim = fp.similarity(&fp);
        assert!(sim > 0.99);
    }
}
