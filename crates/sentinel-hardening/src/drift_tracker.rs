//! Secure configuration drift tracking.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    pub timestamp: DateTime<Utc>,
    pub config_values: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigDrift {
    pub config_key: String,
    pub previous_value: String,
    pub current_value: String,
    pub is_security_regression: bool,
    pub detected_at: DateTime<Utc>,
}

pub struct DriftTracker {
    snapshots: Vec<ConfigSnapshot>,
}

impl DriftTracker {
    pub fn new() -> Self { Self { snapshots: Vec::new() } }

    pub fn take_snapshot(&mut self, values: HashMap<String, String>) {
        self.snapshots.push(ConfigSnapshot { timestamp: Utc::now(), config_values: values });
    }

    pub fn detect_drift(&self) -> Vec<ConfigDrift> {
        if self.snapshots.len() < 2 { return Vec::new(); }
        let prev = &self.snapshots[self.snapshots.len() - 2];
        let curr = &self.snapshots[self.snapshots.len() - 1];
        let mut drifts = Vec::new();

        for (key, curr_val) in &curr.config_values {
            if let Some(prev_val) = prev.config_values.get(key) {
                if prev_val != curr_val {
                    drifts.push(ConfigDrift {
                        config_key: key.clone(),
                        previous_value: prev_val.clone(),
                        current_value: curr_val.clone(),
                        is_security_regression: is_less_restrictive(key, prev_val, curr_val),
                        detected_at: Utc::now(),
                    });
                }
            }
        }
        drifts
    }
}

impl Default for DriftTracker {
    fn default() -> Self { Self::new() }
}

fn is_less_restrictive(_key: &str, prev: &str, curr: &str) -> bool {
    // Simple heuristic: if a value went from restrictive to permissive
    if prev == "0" && curr == "1" { return true; }
    if prev == "disabled" && curr == "enabled" { return true; }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_drift_detection() {
        let mut tracker = DriftTracker::new();
        tracker.take_snapshot(HashMap::from([("ip_forward".to_string(), "0".to_string())]));
        tracker.take_snapshot(HashMap::from([("ip_forward".to_string(), "1".to_string())]));
        let drifts = tracker.detect_drift();
        assert_eq!(drifts.len(), 1);
        assert!(drifts[0].is_security_regression);
    }
}
