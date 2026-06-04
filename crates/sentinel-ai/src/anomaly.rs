//! Anomaly detection using Isolation Forest and statistical models.
//! Detects outliers in event streams without labeled training data.

use serde::{Deserialize, Serialize};

/// Feature vector for anomaly detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureVector {
    /// Feature name → value mapping.
    pub features: Vec<f64>,
    /// Feature names for explainability.
    pub feature_names: Vec<String>,
    /// Entity this vector represents.
    pub entity_id: String,
}

/// Isolation Forest for unsupervised anomaly detection.
pub struct IsolationForest {
    trees: Vec<IsolationTree>,
    sample_size: usize,
    contamination: f64,
}

/// A single isolation tree node.
#[derive(Debug, Clone)]
enum IsolationNode {
    /// Internal split node.
    Split {
        feature_idx: usize,
        split_value: f64,
        left: Box<IsolationNode>,
        right: Box<IsolationNode>,
    },
    /// Leaf node with sample count.
    Leaf { size: usize },
}

/// Single isolation tree.
struct IsolationTree {
    root: IsolationNode,
    max_depth: usize,
}

impl IsolationForest {
    /// Create a new isolation forest.
    pub fn new(n_trees: usize, sample_size: usize, contamination: f64) -> Self {
        Self {
            trees: Vec::with_capacity(n_trees),
            sample_size,
            contamination,
        }
    }

    /// Train the forest on feature vectors.
    pub fn fit(&mut self, data: &[FeatureVector]) {
        if data.is_empty() { return; }
        let n_features = data[0].features.len();
        let max_depth = (self.sample_size as f64).log2().ceil() as usize;
        let n_trees = self.trees.capacity();

        for i in 0..n_trees {
            let sample = subsample(data, self.sample_size, i as u64);
            let root = build_tree(&sample, n_features, 0, max_depth, i as u64);
            self.trees.push(IsolationTree { root, max_depth });
        }
    }

    /// Score a feature vector (higher = more anomalous).
    pub fn anomaly_score(&self, vector: &FeatureVector) -> f64 {
        if self.trees.is_empty() { return 0.0; }

        let avg_path_length: f64 = self.trees.iter()
            .map(|tree| path_length(&tree.root, &vector.features, 0) as f64)
            .sum::<f64>() / self.trees.len() as f64;

        let c_n = c_factor(self.sample_size);
        if c_n == 0.0 { return 0.0; }

        // Anomaly score: 2^(-avg_path_length / c(n))
        2.0_f64.powf(-avg_path_length / c_n)
    }

    /// Detect anomalies — returns indices of anomalous vectors.
    pub fn detect(&self, data: &[FeatureVector]) -> Vec<AnomalyResult> {
        let mut results: Vec<AnomalyResult> = data.iter().map(|v| {
            let score = self.anomaly_score(v);
            AnomalyResult {
                entity_id: v.entity_id.clone(),
                anomaly_score: score,
                is_anomaly: false,
                contributing_features: Vec::new(),
            }
        }).collect();

        // Sort by score, mark top contamination% as anomalies
        let mut scores: Vec<(usize, f64)> = results.iter().enumerate()
            .map(|(i, r)| (i, r.anomaly_score)).collect();
        scores.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

        let n_anomalies = (data.len() as f64 * self.contamination).ceil() as usize;
        for (idx, _) in scores.iter().take(n_anomalies) {
            results[*idx].is_anomaly = true;
        }

        results
    }

    /// Get number of trees.
    pub fn n_trees(&self) -> usize {
        self.trees.len()
    }
}

/// Anomaly detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyResult {
    /// Entity ID.
    pub entity_id: String,
    /// Anomaly score (0-1, higher = more anomalous).
    pub anomaly_score: f64,
    /// Is this classified as anomalous.
    pub is_anomaly: bool,
    /// Features contributing most to the anomaly.
    pub contributing_features: Vec<(String, f64)>,
}

/// Statistical anomaly detector using z-scores.
pub struct StatisticalDetector {
    means: Vec<f64>,
    std_devs: Vec<f64>,
    threshold: f64,
    trained: bool,
}

impl StatisticalDetector {
    /// Create a new detector with z-score threshold.
    pub fn new(threshold: f64) -> Self {
        Self { means: Vec::new(), std_devs: Vec::new(), threshold, trained: false }
    }

    /// Train on normal data.
    pub fn fit(&mut self, data: &[FeatureVector]) {
        if data.is_empty() { return; }
        let n = data[0].features.len();
        self.means = vec![0.0; n];
        self.std_devs = vec![0.0; n];

        let count = data.len() as f64;
        for v in data {
            for (i, &val) in v.features.iter().enumerate() {
                self.means[i] += val / count;
            }
        }
        for v in data {
            for (i, &val) in v.features.iter().enumerate() {
                self.std_devs[i] += (val - self.means[i]).powi(2) / count;
            }
        }
        for sd in &mut self.std_devs {
            *sd = sd.sqrt();
        }
        self.trained = true;
    }

    /// Detect anomalies using z-scores.
    pub fn detect(&self, vector: &FeatureVector) -> Vec<(usize, f64)> {
        if !self.trained { return Vec::new(); }
        let mut anomalies = Vec::new();
        for (i, &val) in vector.features.iter().enumerate() {
            if i < self.std_devs.len() && self.std_devs[i] > f64::EPSILON {
                let z = (val - self.means[i]).abs() / self.std_devs[i];
                if z > self.threshold {
                    anomalies.push((i, z));
                }
            }
        }
        anomalies
    }

    /// Is the detector trained.
    pub fn is_trained(&self) -> bool {
        self.trained
    }
}

fn build_tree(data: &[Vec<f64>], n_features: usize, depth: usize, max_depth: usize, seed: u64) -> IsolationNode {
    if data.len() <= 1 || depth >= max_depth {
        return IsolationNode::Leaf { size: data.len() };
    }

    let feature_idx = ((seed.wrapping_mul(2654435761) >> 16) as usize + depth) % n_features;
    let (min_val, max_val) = data.iter()
        .map(|v| v[feature_idx])
        .fold((f64::MAX, f64::MIN), |(mn, mx), v| (mn.min(v), mx.max(v)));

    if (max_val - min_val).abs() < f64::EPSILON {
        return IsolationNode::Leaf { size: data.len() };
    }

    let split_value = min_val + (max_val - min_val) * (((seed.wrapping_add(depth as u64)).wrapping_mul(6364136223846793005) >> 33) as f64 / (1u64 << 31) as f64);

    let (left_data, right_data): (Vec<_>, Vec<_>) = data.iter()
        .cloned()
        .partition(|v| v[feature_idx] < split_value);

    if left_data.is_empty() || right_data.is_empty() {
        return IsolationNode::Leaf { size: data.len() };
    }

    IsolationNode::Split {
        feature_idx,
        split_value,
        left: Box::new(build_tree(&left_data, n_features, depth + 1, max_depth, seed.wrapping_add(1))),
        right: Box::new(build_tree(&right_data, n_features, depth + 1, max_depth, seed.wrapping_add(2))),
    }
}

fn path_length(node: &IsolationNode, features: &[f64], depth: usize) -> usize {
    match node {
        IsolationNode::Leaf { size } => depth + c_factor(*size) as usize,
        IsolationNode::Split { feature_idx, split_value, left, right } => {
            if *feature_idx < features.len() && features[*feature_idx] < *split_value {
                path_length(left, features, depth + 1)
            } else {
                path_length(right, features, depth + 1)
            }
        }
    }
}

fn c_factor(n: usize) -> f64 {
    if n <= 1 { return 0.0; }
    let n = n as f64;
    2.0 * (n.ln() + 0.5772156649) - 2.0 * (n - 1.0) / n
}

fn subsample(data: &[FeatureVector], size: usize, seed: u64) -> Vec<Vec<f64>> {
    let actual_size = size.min(data.len());
    let mut indices: Vec<usize> = (0..data.len()).collect();
    // Simple deterministic shuffle
    for i in 0..actual_size {
        let j = (seed.wrapping_mul(2654435761).wrapping_add(i as u64) % (data.len() as u64)) as usize;
        indices.swap(i, j);
    }
    indices[..actual_size].iter().map(|&i| data[i].features.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_normal_data(n: usize) -> Vec<FeatureVector> {
        (0..n).map(|i| FeatureVector {
            features: vec![
                5.0 + (i as f64 % 3.0) * 0.1,
                10.0 + (i as f64 % 5.0) * 0.2,
            ],
            feature_names: vec!["f1".into(), "f2".into()],
            entity_id: format!("e{i}"),
        }).collect()
    }

    #[test]
    fn test_isolation_forest_train() {
        let data = make_normal_data(100);
        let mut forest = IsolationForest::new(10, 50, 0.1);
        forest.fit(&data);
        assert_eq!(forest.n_trees(), 10);
    }

    #[test]
    fn test_anomaly_scoring() {
        let data = make_normal_data(100);
        let mut forest = IsolationForest::new(10, 50, 0.1);
        forest.fit(&data);

        let normal = FeatureVector {
            features: vec![5.1, 10.2],
            feature_names: vec!["f1".into(), "f2".into()],
            entity_id: "normal".into(),
        };
        let anomaly = FeatureVector {
            features: vec![100.0, 200.0],
            feature_names: vec!["f1".into(), "f2".into()],
            entity_id: "anomaly".into(),
        };

        let normal_score = forest.anomaly_score(&normal);
        let anomaly_score = forest.anomaly_score(&anomaly);
        assert!(anomaly_score > normal_score, "anomaly score {anomaly_score} should be > normal score {normal_score}");
    }

    #[test]
    fn test_statistical_detector() {
        let data = make_normal_data(50);
        let mut detector = StatisticalDetector::new(3.0);
        detector.fit(&data);
        assert!(detector.is_trained());

        let outlier = FeatureVector {
            features: vec![100.0, 200.0],
            feature_names: vec!["f1".into(), "f2".into()],
            entity_id: "outlier".into(),
        };
        let anomalies = detector.detect(&outlier);
        assert!(!anomalies.is_empty());
    }

    #[test]
    fn test_detect_marks_anomalies() {
        let mut data = make_normal_data(100);
        data.push(FeatureVector {
            features: vec![999.0, 999.0],
            feature_names: vec!["f1".into(), "f2".into()],
            entity_id: "outlier".into(),
        });

        let mut forest = IsolationForest::new(20, 50, 0.05);
        forest.fit(&data);
        let results = forest.detect(&data);
        assert!(results.iter().any(|r| r.is_anomaly));
    }
}
