//! Password policy auditing and strength assessment.

use serde::{Deserialize, Serialize};
use sha2::{Sha256, Digest};

/// Password strength result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordStrength {
    /// Overall score (0-100).
    pub score: u32,
    /// Rating.
    pub rating: PasswordRating,
    /// Issues found.
    pub issues: Vec<String>,
    /// Estimated crack time description.
    pub crack_time: String,
}

/// Password rating.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PasswordRating { VeryWeak, Weak, Fair, Strong, VeryStrong }

/// Assess password strength.
pub fn assess_password(password: &str) -> PasswordStrength {
    let len = password.len();
    let mut score: u32 = 0;
    let mut issues = Vec::new();

    // Length scoring
    if len < 8 { issues.push("Too short (minimum 8 characters)".into()); }
    else if len < 12 { score += 10; }
    else if len < 16 { score += 25; }
    else { score += 40; }

    // Character variety
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_special = password.chars().any(|c| !c.is_alphanumeric());

    if has_lower { score += 10; }
    if has_upper { score += 10; }
    if has_digit { score += 10; }
    if has_special { score += 15; }

    if !has_upper { issues.push("No uppercase letters".into()); }
    if !has_digit { issues.push("No digits".into()); }
    if !has_special { issues.push("No special characters".into()); }

    // Common pattern checks
    let lower = password.to_lowercase();
    let common = ["password", "123456", "qwerty", "admin", "letmein", "welcome", "monkey", "dragon", "master", "login"];
    if common.iter().any(|c| lower.contains(c)) {
        issues.push("Contains common password pattern".into());
        score = score.saturating_sub(30);
    }

    // Sequential characters
    if lower.contains("abc") || lower.contains("123") || lower.contains("xyz") {
        issues.push("Contains sequential characters".into());
        score = score.saturating_sub(10);
    }

    let score = score.min(100);
    let rating = match score {
        0..=20 => PasswordRating::VeryWeak,
        21..=40 => PasswordRating::Weak,
        41..=60 => PasswordRating::Fair,
        61..=80 => PasswordRating::Strong,
        _ => PasswordRating::VeryStrong,
    };

    let crack_time = match score {
        0..=20 => "Seconds".into(),
        21..=40 => "Minutes to hours".into(),
        41..=60 => "Days to weeks".into(),
        61..=80 => "Months to years".into(),
        _ => "Centuries".into(),
    };

    PasswordStrength { score, rating, issues, crack_time }
}

/// Hash a password with SHA-256 (for comparison purposes, not for storage).
pub fn hash_password(password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_weak_password() {
        let result = assess_password("password");
        assert!(result.rating == PasswordRating::VeryWeak || result.rating == PasswordRating::Weak);
    }

    #[test]
    fn test_strong_password() {
        let result = assess_password("Tr0ub4dor&3$ecure!Long");
        assert!(result.score >= 50);
    }

    #[test]
    fn test_hash_password() {
        let hash = hash_password("test");
        assert_eq!(hash.len(), 64);
    }
}
