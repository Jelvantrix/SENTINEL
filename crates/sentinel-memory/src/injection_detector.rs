//! Code injection detection — detect injected code in process memory.

use serde::{Deserialize, Serialize};

/// Injection detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InjectionFinding {
    /// Target PID.
    pub target_pid: u32,
    /// Injection type.
    pub injection_type: InjectionType,
    /// Memory address.
    pub address: u64,
    /// Size.
    pub size: u64,
    /// Confidence (0-1).
    pub confidence: f64,
    /// Description.
    pub description: String,
}

/// Types of memory injection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum InjectionType {
    /// Classic DLL injection.
    DllInjection,
    /// Reflective DLL injection.
    ReflectiveDll,
    /// Process hollowing.
    ProcessHollowing,
    /// Thread hijacking.
    ThreadHijacking,
    /// APC injection.
    ApcInjection,
    /// Shellcode injection.
    ShellcodeInjection,
    /// Module stomping.
    ModuleStomping,
}

/// Shellcode signatures (common shellcode patterns).
pub fn shellcode_signatures() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("x86 NOP sled", vec![0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90]),
        ("x64 syscall", vec![0x0f, 0x05]),
        ("x86 int 0x80", vec![0xcd, 0x80]),
        ("Common shellcode prefix", vec![0x48, 0x31, 0xc0]), // xor rax, rax
        ("Windows API hash", vec![0x68, 0x33, 0x32, 0x00, 0x00]), // push "32\0\0"
    ]
}

/// Check memory bytes for shellcode patterns.
pub fn detect_shellcode(data: &[u8]) -> Vec<(&'static str, usize)> {
    let sigs = shellcode_signatures();
    let mut findings = Vec::new();
    for (name, pattern) in &sigs {
        if let Some(pos) = data.windows(pattern.len()).position(|w| w == pattern.as_slice()) {
            findings.push((*name, pos));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shellcode_nop_sled() {
        let data = vec![0x00; 10];
        let mut test_data = data.clone();
        test_data.extend_from_slice(&[0x90; 10]);
        let findings = detect_shellcode(&test_data);
        assert!(findings.iter().any(|(name, _)| name.contains("NOP")));
    }

    #[test]
    fn test_signatures_count() {
        assert!(shellcode_signatures().len() >= 4);
    }
}
