//! Software Bill of Materials — inventory all software components and their dependencies.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// SBOM document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sbom {
    /// Document ID.
    pub id: Uuid,
    /// Format (CycloneDX, SPDX).
    pub format: SbomFormat,
    /// Components.
    pub components: Vec<SoftwareComponent>,
    /// Total dependency count.
    pub total_dependencies: usize,
}

/// SBOM format.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SbomFormat { CycloneDx, Spdx }

/// A software component in the SBOM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareComponent {
    /// Package name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Package type.
    pub package_type: PackageType,
    /// License.
    pub license: Option<String>,
    /// Direct dependency or transitive.
    pub is_direct: bool,
    /// Known vulnerabilities.
    pub vulnerabilities: Vec<String>,
    /// Hash for integrity.
    pub hash: Option<String>,
}

/// Package ecosystem.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PackageType {
    /// Rust crate.
    Cargo,
    /// npm package.
    Npm,
    /// Python package.
    PyPi,
    /// Go module.
    Go,
    /// Maven (Java).
    Maven,
    /// System package.
    System,
}

/// Generate SBOM from Cargo.lock content.
pub fn parse_cargo_lock(content: &str) -> Vec<SoftwareComponent> {
    let mut components = Vec::new();
    let mut current_name = None;
    let mut current_version = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("name = ") {
            current_name = trimmed.strip_prefix("name = ").map(|s| s.trim_matches('"').to_string());
        } else if trimmed.starts_with("version = ") {
            current_version = trimmed.strip_prefix("version = ").map(|s| s.trim_matches('"').to_string());
        } else if trimmed.is_empty() || trimmed == "[[package]]" {
            if let (Some(name), Some(version)) = (current_name.take(), current_version.take()) {
                components.push(SoftwareComponent {
                    name, version, package_type: PackageType::Cargo,
                    license: None, is_direct: false, vulnerabilities: Vec::new(), hash: None,
                });
            }
        }
    }
    if let (Some(name), Some(version)) = (current_name, current_version) {
        components.push(SoftwareComponent {
            name, version, package_type: PackageType::Cargo,
            license: None, is_direct: false, vulnerabilities: Vec::new(), hash: None,
        });
    }
    components
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cargo_lock() {
        let content = r#"[[package]]
name = "serde"
version = "1.0.193"

[[package]]
name = "tokio"
version = "1.35.0"
"#;
        let components = parse_cargo_lock(content);
        assert_eq!(components.len(), 2);
        assert!(components.iter().any(|c| c.name == "serde"));
    }
}
