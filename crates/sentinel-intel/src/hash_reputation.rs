//! Hash reputation engine — local known-good/known-bad hash database.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HashReputation { KnownGood, KnownBad, Suspicious, Unknown }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashTriageResult {
    pub hash: String,
    pub reputation: HashReputation,
    pub source: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzyMatch {
    pub query_hash: String,
    pub matched_hash: String,
    pub similarity: f64,
    pub reputation: HashReputation,
}

pub struct HashReputationEngine {
    known_good: HashMap<String, String>,
    known_bad: HashMap<String, String>,
}

impl HashReputationEngine {
    pub fn new() -> Self {
        Self { known_good: HashMap::new(), known_bad: HashMap::new() }
    }

    pub fn import_good_list(&mut self, content: &str, source: &str) -> u64 {
        let mut count = 0u64;
        for line in content.lines() {
            let hash = line.trim().to_lowercase();
            if !hash.is_empty() && !hash.starts_with('#') {
                self.known_good.insert(hash, source.to_string());
                count += 1;
            }
        }
        count
    }

    pub fn import_bad_list(&mut self, content: &str, source: &str) -> u64 {
        let mut count = 0u64;
        for line in content.lines() {
            let hash = line.trim().to_lowercase();
            if !hash.is_empty() && !hash.starts_with('#') {
                self.known_bad.insert(hash, source.to_string());
                count += 1;
            }
        }
        count
    }

    pub fn lookup(&self, hash: &str) -> HashTriageResult {
        let normalized = hash.to_lowercase();
        if let Some(source) = self.known_good.get(&normalized) {
            HashTriageResult {
                hash: normalized, reputation: HashReputation::KnownGood,
                source: Some(source.clone()), description: Some("Known good (NSRL/whitelist)".to_string()),
            }
        } else if let Some(source) = self.known_bad.get(&normalized) {
            HashTriageResult {
                hash: normalized, reputation: HashReputation::KnownBad,
                source: Some(source.clone()), description: Some("Known malicious".to_string()),
            }
        } else {
            HashTriageResult {
                hash: normalized, reputation: HashReputation::Unknown,
                source: None, description: None,
            }
        }
    }

    pub fn batch_triage(&self, hashes: &[String]) -> Vec<HashTriageResult> {
        hashes.iter().map(|h| self.lookup(h)).collect()
    }

    pub fn total_count(&self) -> usize { self.known_good.len() + self.known_bad.len() }
}

impl Default for HashReputationEngine {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_lookup() {
        let mut engine = HashReputationEngine::new();
        engine.import_good_list("abc123\ndef456", "NSRL");
        engine.import_bad_list("evil789", "MalwareBazaar");

        assert_eq!(engine.lookup("abc123").reputation, HashReputation::KnownGood);
        assert_eq!(engine.lookup("evil789").reputation, HashReputation::KnownBad);
        assert_eq!(engine.lookup("unknown").reputation, HashReputation::Unknown);
    }

    #[test]
    fn test_batch_triage() {
        let mut engine = HashReputationEngine::new();
        engine.import_good_list("good1\ngood2", "test");
        let results = engine.batch_triage(&["good1".to_string(), "bad".to_string()]);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].reputation, HashReputation::KnownGood);
        assert_eq!(results[1].reputation, HashReputation::Unknown);
    }
}
