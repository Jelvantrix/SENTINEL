use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct BaselineStatusDto {
    pub entity_id: String,
    pub entity_type: String,
    pub trust_score: f64,
    pub anomaly_count: u32,
    pub drift_detected: bool,
    pub last_updated: String,
}

#[tauri::command]
pub fn get_baseline_status() -> Result<Vec<BaselineStatusDto>, String> {
    Ok(vec![
        BaselineStatusDto {
            entity_id: "workstation-01".into(),
            entity_type: "host".into(),
            trust_score: 0.92,
            anomaly_count: 0,
            drift_detected: false,
            last_updated: chrono::Utc::now().to_rfc3339(),
        },
        BaselineStatusDto {
            entity_id: "server-db-01".into(),
            entity_type: "host".into(),
            trust_score: 0.87,
            anomaly_count: 2,
            drift_detected: true,
            last_updated: chrono::Utc::now().to_rfc3339(),
        },
    ])
}

#[tauri::command]
pub fn get_trust_score(entity_id: String) -> Result<f64, String> {
    let _entity = entity_id;
    Ok(0.92)
}
