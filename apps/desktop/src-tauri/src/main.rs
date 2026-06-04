#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod config;
mod state;

use sentinel_graph::GraphEngine;
use sentinel_storage::SqliteStore;
use state::AppState;

fn main() {
    let db = SqliteStore::in_memory().expect("Failed to initialize SQLite database");
    let graph = GraphEngine::new();

    let app_state = AppState::new(db, graph);

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            commands::events::get_events,
            commands::events::get_events_by_time_range,
            commands::events::get_events_by_host,
            commands::events::get_event_count,
            commands::events::search_events,
            commands::graph::get_graph_data,
            commands::graph::get_process_ancestry,
            commands::cases::get_cases,
            commands::cases::create_case,
            commands::cases::link_event_to_case,
            commands::cases::get_alerts,
            commands::ingest::ingest_file,
            commands::ingest::load_sample_data,
            commands::timeline::get_timeline,
            commands::timeline::get_timeline_phases,
            commands::scoring::compute_risk_score,
            commands::scoring::get_scoring_weights,
            commands::rules::get_detection_rules,
            commands::rules::get_rule_count,
            commands::evidence::compute_evidence_hash,
            commands::evidence::verify_evidence_integrity,
            commands::baseline::get_baseline_status,
            commands::baseline::get_trust_score,
            commands::response::get_response_actions,
            commands::response::get_containment_options,
            commands::response::get_platform_stats,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SENTINEL");
}
