//! DLL hijacking and search order abuse detection.

use serde::{Deserialize, Serialize};

/// DLL hijack indicator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DllHijackAlert {
    /// The DLL being hijacked.
    pub dll_name: String,
    /// Path where suspicious DLL was found.
    pub suspicious_path: String,
    /// Expected legitimate path.
    pub expected_path: String,
    /// Loading process.
    pub process_name: String,
    /// Confidence.
    pub confidence: f64,
    /// MITRE technique.
    pub mitre_technique: String,
}

/// Known DLLs commonly targeted for hijacking.
pub fn commonly_hijacked_dlls() -> Vec<(&'static str, &'static str)> {
    vec![
        ("version.dll", r"C:\Windows\System32\version.dll"),
        ("cryptsp.dll", r"C:\Windows\System32\cryptsp.dll"),
        ("dwmapi.dll", r"C:\Windows\System32\dwmapi.dll"),
        ("uxtheme.dll", r"C:\Windows\System32\uxtheme.dll"),
        ("wtsapi32.dll", r"C:\Windows\System32\wtsapi32.dll"),
        ("dbghelp.dll", r"C:\Windows\System32\dbghelp.dll"),
        ("winmm.dll", r"C:\Windows\System32\winmm.dll"),
        ("iphlpapi.dll", r"C:\Windows\System32\iphlpapi.dll"),
    ]
}

/// Detect DLL loaded from unexpected directory.
pub fn detect_dll_hijack(dll_path: &str, loading_process: &str) -> Option<DllHijackAlert> {
    let dll_name = dll_path.rsplit(&['\\', '/'][..]).next()?;
    let dll_lower = dll_name.to_lowercase();

    for (known, expected) in commonly_hijacked_dlls() {
        if dll_lower == known.to_lowercase() {
            let path_lower = dll_path.to_lowercase();
            if !path_lower.contains("system32")
                && !path_lower.contains("syswow64") {
                return Some(DllHijackAlert {
                    dll_name: dll_name.to_string(),
                    suspicious_path: dll_path.to_string(),
                    expected_path: expected.to_string(),
                    process_name: loading_process.to_string(),
                    confidence: 0.75,
                    mitre_technique: "T1574.001".to_string(),
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hijack_detection() {
        let alert = detect_dll_hijack(r"C:\Users\test\Downloads\version.dll", "notepad.exe");
        assert!(alert.is_some());
    }

    #[test]
    fn test_legitimate_path() {
        let alert = detect_dll_hijack(r"C:\Windows\System32\version.dll", "notepad.exe");
        assert!(alert.is_none());
    }
}
