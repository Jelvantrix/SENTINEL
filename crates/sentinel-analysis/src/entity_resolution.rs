//! Entity resolution — resolving different identifiers to the same entity.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identifier {
    pub identifier_type: IdentifierType,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IdentifierType { Username, Email, Hostname, IpAddress, Sid, Uid, Pid, DomainUser }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergedEntity {
    pub canonical_id: Uuid,
    pub identifiers: Vec<Identifier>,
    pub entity_type: String,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TyposquatCandidate {
    pub query: String,
    pub similar_to: String,
    pub distance: usize,
    pub confidence: f64,
}

pub struct EntityResolver {
    mappings: HashMap<String, Uuid>,
}

impl EntityResolver {
    pub fn new() -> Self { Self { mappings: HashMap::new() } }

    pub fn register_mapping(&mut self, identifiers: &[Identifier]) -> Uuid {
        let id = Uuid::new_v4();
        for ident in identifiers {
            let key = format!("{:?}:{}", ident.identifier_type, ident.value.to_lowercase());
            self.mappings.insert(key, id);
        }
        id
    }

    pub fn resolve(&self, identifier: &Identifier) -> Option<Uuid> {
        let key = format!("{:?}:{}", identifier.identifier_type, identifier.value.to_lowercase());
        self.mappings.get(&key).copied()
    }

    /// Detect typosquatting (similar names to known entities).
    pub fn detect_typosquat(&self, name: &str, known_names: &[String]) -> Vec<TyposquatCandidate> {
        known_names.iter().filter_map(|known| {
            let dist = levenshtein(name, known);
            if dist > 0 && dist <= 2 && name != known {
                Some(TyposquatCandidate {
                    query: name.to_string(),
                    similar_to: known.clone(),
                    distance: dist,
                    confidence: 1.0 - (dist as f64 / name.len().max(1) as f64),
                })
            } else { None }
        }).collect()
    }
}

impl Default for EntityResolver {
    fn default() -> Self { Self::new() }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_len = a.len();
    let b_len = b.len();
    let mut matrix = vec![vec![0usize; b_len + 1]; a_len + 1];
    for i in 0..=a_len { matrix[i][0] = i; }
    for j in 0..=b_len { matrix[0][j] = j; }
    for (i, ca) in a.chars().enumerate() {
        for (j, cb) in b.chars().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            matrix[i+1][j+1] = (matrix[i][j+1] + 1).min(matrix[i+1][j] + 1).min(matrix[i][j] + cost);
        }
    }
    matrix[a_len][b_len]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entity_resolution() {
        let mut resolver = EntityResolver::new();
        let id = resolver.register_mapping(&[
            Identifier { identifier_type: IdentifierType::Username, value: "jdoe".to_string() },
            Identifier { identifier_type: IdentifierType::Email, value: "jdoe@company.com".to_string() },
        ]);
        assert_eq!(resolver.resolve(&Identifier { identifier_type: IdentifierType::Username, value: "jdoe".to_string() }), Some(id));
        assert_eq!(resolver.resolve(&Identifier { identifier_type: IdentifierType::Email, value: "jdoe@company.com".to_string() }), Some(id));
    }

    #[test]
    fn test_typosquat() {
        let resolver = EntityResolver::new();
        let known = vec!["svchost.exe".to_string(), "csrss.exe".to_string()];
        let results = resolver.detect_typosquat("svch0st.exe", &known);
        assert!(!results.is_empty());
        assert_eq!(results[0].similar_to, "svchost.exe");
    }
}
