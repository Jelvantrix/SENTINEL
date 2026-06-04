//! Container escape detection — Docker, Kubernetes breakout indicators.

use serde::{Deserialize, Serialize};

/// Container escape indicator types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ContainerEscapeType {
    PrivilegedContainer, HostPathMount, HostPidNamespace,
    HostNetworkNamespace, DockerSocket, CgroupEscape,
    KernelExploit, CapabilityAbuse, ProcfsMount,
}

/// Container escape detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerEscapeAlert {
    /// Escape type.
    pub escape_type: ContainerEscapeType,
    /// Description.
    pub description: String,
    /// Confidence.
    pub confidence: f64,
    /// Affected container ID (if known).
    pub container_id: Option<String>,
    /// MITRE technique.
    pub mitre_technique: String,
}

/// Detect container escape indicators from process/mount info.
pub fn detect_container_escape(mount_info: &str, capabilities: &[&str]) -> Vec<ContainerEscapeAlert> {
    let mut alerts = Vec::new();

    if mount_info.contains("/var/run/docker.sock") {
        alerts.push(ContainerEscapeAlert {
            escape_type: ContainerEscapeType::DockerSocket,
            description: "Docker socket mounted inside container".to_string(),
            confidence: 0.9,
            container_id: None,
            mitre_technique: "T1611".to_string(),
        });
    }

    if mount_info.contains("type cgroup") && mount_info.contains("rw") {
        alerts.push(ContainerEscapeAlert {
            escape_type: ContainerEscapeType::CgroupEscape,
            description: "Writable cgroup mount detected".to_string(),
            confidence: 0.8,
            container_id: None,
            mitre_technique: "T1611".to_string(),
        });
    }

    let dangerous_caps = ["SYS_ADMIN", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH"];
    for cap in capabilities {
        if dangerous_caps.contains(cap) {
            alerts.push(ContainerEscapeAlert {
                escape_type: ContainerEscapeType::CapabilityAbuse,
                description: format!("Dangerous capability: {cap}"),
                confidence: 0.7,
                container_id: None,
                mitre_technique: "T1611".to_string(),
            });
        }
    }

    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_docker_socket() {
        let alerts = detect_container_escape("/var/run/docker.sock mount", &[]);
        assert!(!alerts.is_empty());
        assert_eq!(alerts[0].escape_type, ContainerEscapeType::DockerSocket);
    }

    #[test]
    fn test_dangerous_cap() {
        let alerts = detect_container_escape("", &["SYS_ADMIN"]);
        assert!(!alerts.is_empty());
    }
}
