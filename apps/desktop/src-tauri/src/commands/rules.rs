use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct RuleDto {
    pub id: String,
    pub name: String,
    pub status: String,
    pub severity: u8,
    pub confidence: String,
    pub tactic: Option<String>,
    pub technique: Option<String>,
    pub description: String,
    pub tags: Vec<String>,
}

#[tauri::command]
pub fn get_detection_rules() -> Result<Vec<RuleDto>, String> {
    let detectors = vec![
        ("lolbin", "LOLBin Detector", "Execution", "T1059"),
        ("ransomware", "Ransomware Behavior", "Impact", "T1486"),
        ("fileless", "Fileless Malware", "Defense Evasion", "T1027"),
        ("persistence", "Persistence Detector", "Persistence", "T1053"),
        ("hollowing", "Process Hollowing", "Defense Evasion", "T1055"),
        ("dll_hijack", "DLL Hijack Detector", "Persistence", "T1574"),
        ("credential", "Credential Access", "Credential Access", "T1003"),
        ("container_escape", "Container Escape", "Privilege Escalation", "T1611"),
    ];

    Ok(detectors
        .iter()
        .map(|(id, name, tactic, technique)| RuleDto {
            id: id.to_string(),
            name: name.to_string(),
            status: "Stable".into(),
            severity: 8,
            confidence: "High".into(),
            tactic: Some(tactic.to_string()),
            technique: Some(technique.to_string()),
            description: format!("{name} — built-in advanced detector"),
            tags: vec!["built-in".into(), tactic.to_lowercase()],
        })
        .collect())
}

#[tauri::command]
pub fn get_rule_count() -> Result<usize, String> {
    Ok(8)
}
