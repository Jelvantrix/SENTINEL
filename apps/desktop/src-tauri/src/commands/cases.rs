use crate::state::AppState;
use tauri::State;

#[tauri::command]
pub fn get_cases(state: State<'_, AppState>) -> Result<Vec<serde_json::Value>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.query_cases().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn create_case(
    title: String,
    description: String,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let case_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    db.create_case_str(&case_id, &title, &description, "analyst")
        .map_err(|e| e.to_string())?;

    Ok(serde_json::json!({
        "case_id": case_id,
        "title": title,
        "description": description,
        "status": "open",
        "severity": 5,
        "created_by": "analyst",
        "assigned_to": null,
        "opened_at": now,
        "closed_at": null,
        "tags": [],
        "linked_events": [],
        "linked_evidence": [],
        "notes": []
    }))
}

#[tauri::command]
pub fn link_event_to_case(
    case_id: String,
    event_id: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.link_event_to_case(&case_id, &event_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_alerts(state: State<'_, AppState>) -> Result<Vec<serde_json::Value>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.query_alerts().map_err(|e| e.to_string())
}
