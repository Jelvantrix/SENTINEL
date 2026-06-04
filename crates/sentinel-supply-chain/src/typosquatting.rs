//! Typosquatting detection — detect packages with names similar to popular packages.

use serde::{Deserialize, Serialize};

/// Typosquatting detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TyposquatResult {
    /// Suspicious package name.
    pub suspicious_name: String,
    /// Likely intended package.
    pub intended_package: String,
    /// Similarity score (0-1).
    pub similarity: f64,
    /// Type of typosquat.
    pub squat_type: SquatType,
}

/// Types of typosquatting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SquatType {
    /// Character substitution (e.g., l→1, o→0).
    Substitution,
    /// Missing/extra character.
    Omission,
    /// Transposed characters.
    Transposition,
    /// Added prefix/suffix.
    Affixation,
    /// Hyphen manipulation.
    HyphenManipulation,
}

/// Popular packages to check against.
pub fn popular_packages() -> Vec<&'static str> {
    vec![
        "serde", "tokio", "reqwest", "clap", "rand", "chrono", "uuid",
        "regex", "hyper", "axum", "actix-web", "diesel", "sqlx",
        "express", "react", "lodash", "axios", "webpack", "babel",
        "requests", "flask", "django", "numpy", "pandas", "tensorflow",
    ]
}

/// Calculate Levenshtein edit distance.
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();

    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in 0..=m { dp[i][0] = i; }
    for j in 0..=n { dp[0][j] = j; }

    for i in 1..=m {
        for j in 1..=n {
            let cost = if a_chars[i-1] == b_chars[j-1] { 0 } else { 1 };
            dp[i][j] = (dp[i-1][j] + 1).min(dp[i][j-1] + 1).min(dp[i-1][j-1] + cost);
        }
    }
    dp[m][n]
}

/// Check if a package name is a potential typosquat.
pub fn detect_typosquat(name: &str) -> Vec<TyposquatResult> {
    let popular = popular_packages();
    let mut results = Vec::new();

    for pkg in &popular {
        if *pkg == name { continue; }
        let dist = edit_distance(name, pkg);
        let max_len = name.len().max(pkg.len());
        let similarity = 1.0 - (dist as f64 / max_len as f64);

        if dist <= 2 && similarity > 0.7 {
            let squat_type = if dist == 1 && name.len() == pkg.len() {
                SquatType::Substitution
            } else if name.len() != pkg.len() && dist == 1 {
                SquatType::Omission
            } else {
                SquatType::Transposition
            };

            results.push(TyposquatResult {
                suspicious_name: name.to_string(),
                intended_package: pkg.to_string(),
                similarity,
                squat_type,
            });
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_edit_distance() {
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("serde", "serde"), 0);
        assert_eq!(edit_distance("serde", "serd"), 1);
    }

    #[test]
    fn test_typosquat_detection() {
        let results = detect_typosquat("serd");
        assert!(results.iter().any(|r| r.intended_package == "serde"));
    }

    #[test]
    fn test_legitimate_package() {
        let results = detect_typosquat("completely-unique-name-xyz");
        assert!(results.is_empty());
    }
}
