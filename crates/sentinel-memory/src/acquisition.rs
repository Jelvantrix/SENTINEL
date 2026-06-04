//! Memory acquisition and process memory analysis.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Memory region descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRegion {
    /// Start address.
    pub start_addr: u64,
    /// End address.
    pub end_addr: u64,
    /// Permissions (rwxp).
    pub permissions: String,
    /// Mapped file path.
    pub mapped_file: Option<String>,
    /// Is this region suspicious.
    pub is_suspicious: bool,
    /// Entropy of the region.
    pub entropy: Option<f64>,
}

/// Process memory map.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessMemoryMap {
    /// PID.
    pub pid: u32,
    /// Process name.
    pub name: String,
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Memory regions.
    pub regions: Vec<MemoryRegion>,
    /// Total virtual memory.
    pub total_virtual: u64,
    /// Total resident memory.
    pub total_resident: u64,
}

/// Detect suspicious memory regions.
pub fn detect_suspicious_regions(regions: &[MemoryRegion]) -> Vec<(usize, &str)> {
    let mut suspicious = Vec::new();
    for (i, region) in regions.iter().enumerate() {
        // RWX memory (read-write-execute) — common in code injection
        if region.permissions.contains('r') && region.permissions.contains('w') && region.permissions.contains('x') {
            suspicious.push((i, "RWX memory region — possible code injection"));
        }
        // Anonymous executable memory
        if region.mapped_file.is_none() && region.permissions.contains('x') {
            suspicious.push((i, "Anonymous executable memory — possible shellcode"));
        }
        // High entropy in executable region
        if let Some(entropy) = region.entropy {
            if entropy > 7.5 && region.permissions.contains('x') {
                suspicious.push((i, "High entropy executable region — possible packed/encrypted code"));
            }
        }
    }
    suspicious
}

/// Parse /proc/[pid]/maps format.
pub fn parse_proc_maps(maps_content: &str) -> Vec<MemoryRegion> {
    maps_content.lines().filter_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 { return None; }
        let addr_parts: Vec<&str> = parts[0].split('-').collect();
        if addr_parts.len() != 2 { return None; }
        let start = u64::from_str_radix(addr_parts[0], 16).ok()?;
        let end = u64::from_str_radix(addr_parts[1], 16).ok()?;
        let perms = parts[1].to_string();
        let mapped = if parts.len() >= 6 && !parts[5].starts_with('[') {
            Some(parts[5..].join(" "))
        } else { None };

        Some(MemoryRegion {
            start_addr: start, end_addr: end, permissions: perms,
            mapped_file: mapped, is_suspicious: false, entropy: None,
        })
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suspicious_rwx() {
        let regions = vec![MemoryRegion {
            start_addr: 0x1000, end_addr: 0x2000,
            permissions: "rwxp".into(), mapped_file: None,
            is_suspicious: false, entropy: None,
        }];
        let suspicious = detect_suspicious_regions(&regions);
        assert!(suspicious.len() >= 1);
    }

    #[test]
    fn test_parse_proc_maps() {
        let maps = "00400000-00452000 r-xp 00000000 08:01 12345 /usr/bin/test\n7fff00000000-7fff00001000 rwxp 00000000 00:00 0\n";
        let regions = parse_proc_maps(maps);
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0].permissions, "r-xp");
    }
}
