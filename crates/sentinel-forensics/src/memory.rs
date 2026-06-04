//! Process memory artifact reconstruction from /proc filesystem.
//! Detects shellcode indicators, fileless execution, and suspicious memory regions.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Process memory profile from /proc.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessMemoryProfile {
    pub pid: u32,
    pub comm: String,
    pub executable: Option<PathBuf>,
    pub command_line: String,
    pub memory_maps: Vec<MemoryRegion>,
    pub open_fds: Vec<FileDescriptor>,
    pub environment: Vec<(String, String)>,
    pub total_rss_kb: u64,
    pub rwx_region_count: usize,
}

/// A memory-mapped region.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub permissions: String,
    pub offset: u64,
    pub device: String,
    pub inode: u64,
    pub pathname: Option<String>,
}

/// An open file descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDescriptor {
    pub fd: u32,
    pub target: String,
    pub fd_type: FdType,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FdType {
    File,
    Socket,
    Pipe,
    Device,
    Anon,
    Unknown,
}

/// RWX memory region — potential shellcode indicator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RwxRegion {
    pub pid: u32,
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub pathname: Option<String>,
    pub is_anonymous: bool,
}

/// Fileless execution indicator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilelessIndicator {
    pub pid: u32,
    pub process_name: String,
    pub indicator_type: FilelessType,
    pub confidence: f64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FilelessType {
    NoBackingFile,
    MemfdExecute,
    DeletedExecutable,
    AnonymousRwx,
}

/// Process memory inspector.
pub struct ProcessMemoryInspector;

impl ProcessMemoryInspector {
    pub fn new() -> Self { Self }

    /// Parse /proc/[pid]/maps content.
    pub fn parse_maps(&self, content: &str) -> Vec<MemoryRegion> {
        let mut regions = Vec::new();
        for line in content.lines() {
            if let Some(region) = self.parse_map_line(line) {
                regions.push(region);
            }
        }
        regions
    }

    fn parse_map_line(&self, line: &str) -> Option<MemoryRegion> {
        let parts: Vec<&str> = line.splitn(6, char::is_whitespace).collect();
        if parts.len() < 5 { return None; }

        let addr_parts: Vec<&str> = parts[0].split('-').collect();
        if addr_parts.len() != 2 { return None; }

        let start = u64::from_str_radix(addr_parts[0], 16).ok()?;
        let end = u64::from_str_radix(addr_parts[1], 16).ok()?;

        Some(MemoryRegion {
            start,
            end,
            permissions: parts[1].to_string(),
            offset: u64::from_str_radix(parts[2], 16).unwrap_or(0),
            device: parts[3].to_string(),
            inode: parts[4].trim().parse().unwrap_or(0),
            pathname: parts.get(5).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        })
    }

    /// Detect RWX (read-write-execute) memory regions.
    pub fn detect_rwx_regions(&self, pid: u32, maps: &[MemoryRegion]) -> Vec<RwxRegion> {
        maps.iter()
            .filter(|r| r.permissions.contains("rwx"))
            .map(|r| RwxRegion {
                pid,
                start: r.start,
                end: r.end,
                size: r.end - r.start,
                pathname: r.pathname.clone(),
                is_anonymous: r.pathname.is_none() || r.inode == 0,
            })
            .collect()
    }

    /// Detect fileless execution indicators.
    pub fn detect_fileless(&self, pid: u32, comm: &str, maps: &[MemoryRegion]) -> Option<FilelessIndicator> {
        // Check for memfd: execution
        let has_memfd = maps.iter().any(|r| {
            r.pathname.as_ref().map_or(false, |p| p.starts_with("/memfd:"))
                && r.permissions.contains('x')
        });
        if has_memfd {
            return Some(FilelessIndicator {
                pid,
                process_name: comm.to_string(),
                indicator_type: FilelessType::MemfdExecute,
                confidence: 0.85,
                description: "Process executing from memfd (memory-only file)".to_string(),
            });
        }

        // Check for deleted executable
        let has_deleted = maps.iter().any(|r| {
            r.pathname.as_ref().map_or(false, |p| p.contains("(deleted)"))
                && r.permissions.contains('x')
        });
        if has_deleted {
            return Some(FilelessIndicator {
                pid,
                process_name: comm.to_string(),
                indicator_type: FilelessType::DeletedExecutable,
                confidence: 0.7,
                description: "Process executable has been deleted from disk".to_string(),
            });
        }

        // Check for anonymous executable regions
        let anon_rwx_count = maps.iter().filter(|r| {
            r.permissions.contains("rwx") && r.pathname.is_none()
        }).count();
        if anon_rwx_count > 2 {
            return Some(FilelessIndicator {
                pid,
                process_name: comm.to_string(),
                indicator_type: FilelessType::AnonymousRwx,
                confidence: 0.6,
                description: format!("{} anonymous RWX regions detected", anon_rwx_count),
            });
        }

        None
    }

    /// Parse /proc/[pid]/fd listing.
    pub fn parse_fd_link(&self, fd: u32, target: &str) -> FileDescriptor {
        let fd_type = if target.starts_with("socket:") {
            FdType::Socket
        } else if target.starts_with("pipe:") {
            FdType::Pipe
        } else if target.starts_with("/dev/") {
            FdType::Device
        } else if target.starts_with("anon_inode:") {
            FdType::Anon
        } else if target.starts_with('/') {
            FdType::File
        } else {
            FdType::Unknown
        };

        FileDescriptor {
            fd,
            target: target.to_string(),
            fd_type,
        }
    }
}

impl Default for ProcessMemoryInspector {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_maps() {
        let inspector = ProcessMemoryInspector::new();
        let maps = "00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/bash\n\
                     7f1234000000-7f1234021000 rwxp 00000000 00:00 0   \n\
                     7ffd12345000-7ffd12367000 rw-p 00000000 00:00 0   [stack]";
        let regions = inspector.parse_maps(maps);
        assert_eq!(regions.len(), 3);
        assert_eq!(regions[0].permissions, "r-xp");
        assert!(regions[0].pathname.as_ref().unwrap().contains("bash"));
    }

    #[test]
    fn test_detect_rwx() {
        let inspector = ProcessMemoryInspector::new();
        let regions = vec![
            MemoryRegion {
                start: 0x1000, end: 0x2000, permissions: "rwxp".to_string(),
                offset: 0, device: "00:00".to_string(), inode: 0, pathname: None,
            },
            MemoryRegion {
                start: 0x3000, end: 0x4000, permissions: "r-xp".to_string(),
                offset: 0, device: "00:00".to_string(), inode: 1, pathname: Some("/usr/bin/bash".to_string()),
            },
        ];
        let rwx = inspector.detect_rwx_regions(1234, &regions);
        assert_eq!(rwx.len(), 1);
        assert!(rwx[0].is_anonymous);
    }

    #[test]
    fn test_detect_memfd_fileless() {
        let inspector = ProcessMemoryInspector::new();
        let regions = vec![MemoryRegion {
            start: 0x1000, end: 0x2000, permissions: "r-xp".to_string(),
            offset: 0, device: "00:00".to_string(), inode: 0,
            pathname: Some("/memfd:payload (deleted)".to_string()),
        }];
        let result = inspector.detect_fileless(1234, "evil", &regions);
        assert!(result.is_some());
        assert_eq!(result.unwrap().indicator_type, FilelessType::MemfdExecute);
    }

    #[test]
    fn test_parse_fd() {
        let inspector = ProcessMemoryInspector::new();
        let fd = inspector.parse_fd_link(3, "socket:[12345]");
        assert_eq!(fd.fd_type, FdType::Socket);
        let fd = inspector.parse_fd_link(4, "/var/log/syslog");
        assert_eq!(fd.fd_type, FdType::File);
    }
}
