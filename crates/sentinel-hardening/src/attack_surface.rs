//! Attack surface quantification.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackSurface {
    pub external_score: f64,
    pub internal_score: f64,
    pub credential_score: f64,
    pub supply_chain_score: f64,
    pub overall_score: f64,
    pub trend: SurfaceTrend,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SurfaceTrend { Growing, Shrinking, Stable }

pub struct AttackSurfaceCalculator;

impl AttackSurfaceCalculator {
    pub fn new() -> Self { Self }

    pub fn calculate(&self, open_ports: usize, priv_accounts: usize, _unpatched_cves: usize, third_party_packages: usize) -> AttackSurface {
        let external = (open_ports as f64 / 10.0).min(100.0);
        let internal = (priv_accounts as f64 * 5.0).min(100.0);
        let credential = (priv_accounts as f64 * 3.0).min(100.0);
        let supply_chain = (third_party_packages as f64 / 5.0).min(100.0);
        let overall = (external + internal + credential + supply_chain) / 4.0;

        AttackSurface {
            external_score: external, internal_score: internal,
            credential_score: credential, supply_chain_score: supply_chain,
            overall_score: overall, trend: SurfaceTrend::Stable,
        }
    }
}

impl Default for AttackSurfaceCalculator {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attack_surface() {
        let calc = AttackSurfaceCalculator::new();
        let result = calc.calculate(20, 5, 3, 100);
        assert!(result.overall_score > 0.0);
        assert!(result.external_score > 0.0);
    }
}
