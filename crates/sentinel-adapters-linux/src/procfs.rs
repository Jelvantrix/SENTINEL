use crate::{AdapterError, Result};
use serde_json::{json, Value};
use std::path::Path;

/// Read process information from /proc on Linux
pub fn read_process(pid: u32) -> Result<Value> {
    let proc_path = Path::new("/proc").join(pid.to_string());
    if !proc_path.exists() {
        return Err(AdapterError::Read(format!("Process {} not found", pid)));
    }

    let cmdline = std::fs::read_to_string(proc_path.join("cmdline"))
        .unwrap_or_default()
        .replace('\0', " ")
        .trim()
        .to_string();

    let status = std::fs::read_to_string(proc_path.join("status")).unwrap_or_default();
    let ppid = parse_status_field(&status, "PPid").unwrap_or(0);
    let uid = parse_status_field(&status, "Uid").unwrap_or(0);
    let name = parse_status_string(&status, "Name").unwrap_or_default();

    let exe = std::fs::read_link(proc_path.join("exe"))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let cwd = std::fs::read_link(proc_path.join("cwd"))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    Ok(json!({
        "pid": pid,
        "ppid": ppid,
        "uid": uid,
        "name": name,
        "exe": exe,
        "cmdline": cmdline,
        "cwd": cwd,
        "hostname": hostname(),
    }))
}

/// List all running processes
pub fn list_processes() -> Result<Vec<Value>> {
    let mut processes = Vec::new();

    for entry in std::fs::read_dir("/proc").map_err(AdapterError::Io)? {
        let entry = entry.map_err(AdapterError::Io)?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Ok(pid) = name.parse::<u32>() {
            if let Ok(info) = read_process(pid) {
                processes.push(info);
            }
        }
    }

    Ok(processes)
}

fn parse_status_field(status: &str, field: &str) -> Option<u32> {
    status
        .lines()
        .find(|line| line.starts_with(field))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

fn parse_status_string(status: &str, field: &str) -> Option<String> {
    status
        .lines()
        .find(|line| line.starts_with(field))
        .and_then(|line| line.split_whitespace().nth(1))
        .map(String::from)
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "localhost".to_string())
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_self_process() {
        let pid = std::process::id();
        let info = read_process(pid).unwrap();
        assert_eq!(info["pid"], pid);
    }

    #[test]
    fn test_list_processes() {
        let procs = list_processes().unwrap();
        assert!(!procs.is_empty());
    }
}
