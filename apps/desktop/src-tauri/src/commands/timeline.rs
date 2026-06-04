use crate::state::AppState;
use serde::Serialize;
use tauri::State;

#[derive(Debug, Clone, Serialize)]
pub struct TimelineEntryDto {
    pub event_id: String,
    pub timestamp: String,
    pub event_class: String,
    pub hostname: String,
    pub actor: Option<String>,
    pub summary: String,
    pub severity: Option<u8>,
    pub phase: Option<String>,
    pub domain: String,
}

#[tauri::command]
pub fn get_timeline(
    start: String,
    end: String,
    limit: usize,
    state: State<'_, AppState>,
) -> Result<Vec<TimelineEntryDto>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let events = db
        .query_events_by_time(&start, &end, limit)
        .map_err(|e| e.to_string())?;

    let mut builder = sentinel_timeline::TimelineBuilder::new();
    for event in &events {
        builder.add_event(event);
    }
    let entries = builder.sorted_entries();

    Ok(entries
        .iter()
        .map(|e| TimelineEntryDto {
            event_id: e.event_id.to_string(),
            timestamp: e.timestamp.to_rfc3339(),
            event_class: format!("{:?}", e.event_class),
            hostname: e.hostname.clone(),
            actor: e.actor.clone(),
            summary: e.summary.clone(),
            severity: e.severity,
            phase: e.phase.map(|p| format!("{:?}", p)),
            domain: format!("{:?}", e.domain),
        })
        .collect())
}

#[tauri::command]
pub fn get_timeline_phases() -> Result<Vec<String>, String> {
    Ok(vec![
        "InitialAccess".into(),
        "Execution".into(),
        "Persistence".into(),
        "PrivilegeEscalation".into(),
        "DefenseEvasion".into(),
        "CredentialAccess".into(),
        "Discovery".into(),
        "LateralMovement".into(),
        "Collection".into(),
        "Exfiltration".into(),
        "Impact".into(),
    ])
}
