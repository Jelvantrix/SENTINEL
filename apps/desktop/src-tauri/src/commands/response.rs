use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ResponseActionDto {
    pub id: String,
    pub action_type: String,
    pub target: String,
    pub status: String,
    pub requires_approval: bool,
    pub created_at: String,
}

#[tauri::command]
pub fn get_response_actions() -> Result<Vec<ResponseActionDto>, String> {
    Ok(vec![])
}

#[tauri::command]
pub fn get_containment_options() -> Result<Vec<String>, String> {
    Ok(vec![
        "network_isolation".into(),
        "process_termination".into(),
        "account_disable".into(),
        "firewall_block".into(),
        "quarantine_file".into(),
        "quarantine_service".into(),
    ])
}

#[tauri::command]
pub fn get_platform_stats() -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({
        "total_crates": 46,
        "total_tests": 464,
        "build_phases": 6,
        "phases_complete": 6,
        "architecture_layers": 12,
        "detection_rules": 8,
        "integrations": 8,
        "forensic_modules": 9,
        "intel_modules": 10,
        "pentest_modules": 10,
    }))
}
