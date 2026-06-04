use crate::state::AppState;
use tauri::State;

#[tauri::command]
pub fn get_events(
    limit: usize,
    host_filter: Option<String>,
    _class_filter: Option<String>,
    state: State<'_, AppState>,
) -> Result<Vec<serde_json::Value>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    if let Some(host) = host_filter {
        let events = db
            .query_events_by_host(&host, limit)
            .map_err(|e| e.to_string())?;
        events
            .iter()
            .map(|e| serde_json::to_value(e).map_err(|e| e.to_string()))
            .collect()
    } else {
        let events = db
            .query_events_by_time("1970-01-01T00:00:00Z", "2099-12-31T23:59:59Z", limit)
            .map_err(|e| e.to_string())?;
        events
            .iter()
            .map(|e| serde_json::to_value(e).map_err(|e| e.to_string()))
            .collect()
    }
}

#[tauri::command]
pub fn get_events_by_time_range(
    start: String,
    end: String,
    limit: usize,
    state: State<'_, AppState>,
) -> Result<Vec<serde_json::Value>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let events = db
        .query_events_by_time(&start, &end, limit)
        .map_err(|e| e.to_string())?;
    events
        .iter()
        .map(|e| serde_json::to_value(e).map_err(|e| e.to_string()))
        .collect()
}

#[tauri::command]
pub fn get_events_by_host(
    hostname: String,
    limit: usize,
    state: State<'_, AppState>,
) -> Result<Vec<serde_json::Value>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let events = db
        .query_events_by_host(&hostname, limit)
        .map_err(|e| e.to_string())?;
    events
        .iter()
        .map(|e| serde_json::to_value(e).map_err(|e| e.to_string()))
        .collect()
}

#[tauri::command]
pub fn get_event_count(state: State<'_, AppState>) -> Result<u64, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.event_count().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn search_events(
    _query: String,
    limit: usize,
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let events = db
        .query_events_by_time("1970-01-01T00:00:00Z", "2099-12-31T23:59:59Z", limit)
        .map_err(|e| e.to_string())?;
    Ok(events.iter().map(|e| e.event_id.to_string()).collect())
}
