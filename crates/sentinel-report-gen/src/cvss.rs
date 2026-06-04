//! CVSS v3.1 scoring calculator.

use serde::{Deserialize, Serialize};

/// CVSS v3.1 base score inputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CvssInput {
    /// Attack vector.
    pub attack_vector: AttackVector,
    /// Attack complexity.
    pub attack_complexity: AttackComplexity,
    /// Privileges required.
    pub privileges_required: PrivilegesRequired,
    /// User interaction.
    pub user_interaction: UserInteraction,
    /// Scope change.
    pub scope: Scope,
    /// Confidentiality impact.
    pub confidentiality: Impact,
    /// Integrity impact.
    pub integrity: Impact,
    /// Availability impact.
    pub availability: Impact,
}

/// Attack vectors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AttackVector { Network, Adjacent, Local, Physical }

/// Attack complexity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AttackComplexity { Low, High }

/// Privileges required.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PrivilegesRequired { None, Low, High }

/// User interaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum UserInteraction { None, Required }

/// Scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Scope { Unchanged, Changed }

/// Impact levels.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Impact { None, Low, High }

/// Calculate CVSS v3.1 base score.
#[allow(clippy::many_single_char_names)]
pub fn calculate_cvss(input: &CvssInput) -> f64 {
    let av = match input.attack_vector { AttackVector::Network => 0.85, AttackVector::Adjacent => 0.62, AttackVector::Local => 0.55, AttackVector::Physical => 0.2 };
    let ac = match input.attack_complexity { AttackComplexity::Low => 0.77, AttackComplexity::High => 0.44 };
    let ui = match input.user_interaction { UserInteraction::None => 0.85, UserInteraction::Required => 0.62 };

    let scope_changed = matches!(input.scope, Scope::Changed);

    let pr = match (&input.privileges_required, scope_changed) {
        (PrivilegesRequired::None, _) => 0.85,
        (PrivilegesRequired::Low, false) => 0.62,
        (PrivilegesRequired::Low, true) => 0.68,
        (PrivilegesRequired::High, false) => 0.27,
        (PrivilegesRequired::High, true) => 0.50,
    };

    let c = match input.confidentiality { Impact::None => 0.0, Impact::Low => 0.22, Impact::High => 0.56 };
    let i = match input.integrity { Impact::None => 0.0, Impact::Low => 0.22, Impact::High => 0.56 };
    let a = match input.availability { Impact::None => 0.0, Impact::Low => 0.22, Impact::High => 0.56 };

    let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));

    if iss <= 0.0 { return 0.0; }

    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02_f64).powf(15.0)
    } else {
        6.42 * iss
    };

    let exploitability = 8.22 * av * ac * pr * ui;

    if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0_f64)
    } else {
        (impact + exploitability).min(10.0_f64)
    }
}

/// Convert score to severity rating.
pub fn severity_from_score(score: f64) -> &'static str {
    match score {
        s if s >= 9.0 => "Critical",
        s if s >= 7.0 => "High",
        s if s >= 4.0 => "Medium",
        s if s > 0.0 => "Low",
        _ => "None",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_critical_cvss() {
        let input = CvssInput {
            attack_vector: AttackVector::Network, attack_complexity: AttackComplexity::Low,
            privileges_required: PrivilegesRequired::None, user_interaction: UserInteraction::None,
            scope: Scope::Changed, confidentiality: Impact::High, integrity: Impact::High, availability: Impact::High,
        };
        let score = calculate_cvss(&input);
        assert!(score >= 9.0);
        assert_eq!(severity_from_score(score), "Critical");
    }

    #[test]
    fn test_low_cvss() {
        let input = CvssInput {
            attack_vector: AttackVector::Physical, attack_complexity: AttackComplexity::High,
            privileges_required: PrivilegesRequired::High, user_interaction: UserInteraction::Required,
            scope: Scope::Unchanged, confidentiality: Impact::Low, integrity: Impact::None, availability: Impact::None,
        };
        let score = calculate_cvss(&input);
        assert!(score < 4.0);
    }
}
