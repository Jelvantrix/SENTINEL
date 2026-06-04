use crate::state::AppState;
use sentinel_events::{NormalizedEvent, SourceType};
use sentinel_graph::{EntityType, GraphEdge, GraphEngine, GraphNode, RelationshipType};
use sentinel_normalization::Normalizer;
use tauri::State;
use uuid::Uuid;

fn parse_source_type(s: &str) -> Option<SourceType> {
    match s {
        "linux_audit" | "linux-audit" => Some(SourceType::LinuxAudit),
        "windows_evtx" | "windows-evtx" => Some(SourceType::WindowsEvtx),
        "syslog" => Some(SourceType::Syslog),
        "zeek" => Some(SourceType::Zeek),
        "procfs" => Some(SourceType::Procfs),
        "manual" => Some(SourceType::Manual),
        _ => None,
    }
}

#[tauri::command]
pub fn ingest_file(
    file_path: String,
    source_type: String,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let content = std::fs::read_to_string(&file_path).map_err(|e| e.to_string())?;
    let normalizer = Normalizer::new();
    let st = parse_source_type(&source_type)
        .ok_or_else(|| format!("Unknown source type: {source_type}"))?;
    let mut count = 0;

    let db = state.db.lock().map_err(|e| e.to_string())?;
    let mut graph = state.graph.lock().map_err(|e| e.to_string())?;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
            if let Ok(event) = normalizer.normalize(&value, &st) {
                if db.insert_event(&event).is_ok() {
                    add_event_to_graph(&event, &mut graph);
                    count += 1;
                }
            }
        }
    }

    Ok(count)
}

#[tauri::command]
pub fn load_sample_data(state: State<'_, AppState>) -> Result<usize, String> {
    let sample_files = vec![
        (
            "data/samples/windows-incident.jsonl",
            SourceType::WindowsEvtx,
        ),
        ("data/samples/linux-audit.jsonl", SourceType::LinuxAudit),
    ];

    let normalizer = Normalizer::new();
    let mut total_count = 0;

    let db = state.db.lock().map_err(|e| e.to_string())?;
    let mut graph = state.graph.lock().map_err(|e| e.to_string())?;

    for (path, source_type) in sample_files {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
                if let Ok(event) = normalizer.normalize(&value, &source_type) {
                    if db.insert_event(&event).is_ok() {
                        add_event_to_graph(&event, &mut graph);
                        total_count += 1;
                    }
                }
            }
        }
    }

    Ok(total_count)
}

fn add_event_to_graph(event: &NormalizedEvent, graph: &mut GraphEngine) {
    let host_node = GraphNode::new(
        EntityType::Asset,
        Uuid::new_v4(),
        event.host.hostname.clone(),
    );
    let host_id = match graph.add_node(host_node) {
        Ok(id) => id,
        Err(_) => return,
    };

    if let Some(ref proc) = event.process {
        let label = format!(
            "{}({})",
            proc.executable
                .split('/')
                .next_back()
                .unwrap_or(&proc.executable),
            proc.pid
        );
        let proc_node = GraphNode::new(EntityType::Process, Uuid::new_v4(), label);
        if let Ok(proc_id) = graph.add_node(proc_node) {
            let _ = graph.add_edge(
                &host_id,
                &proc_id,
                GraphEdge::new(RelationshipType::HostsProcess),
            );
        }
    }

    if let Some(ref net) = event.network {
        let label = format!("{}:{}", net.dst_ip, net.dst_port);
        let net_node = GraphNode::new(EntityType::NetworkFlow, Uuid::new_v4(), label);
        if let Ok(net_id) = graph.add_node(net_node) {
            let _ = graph.add_edge(
                &host_id,
                &net_id,
                GraphEdge::new(RelationshipType::InitiatesConnection),
            );
        }
    }

    if let Some(ref file) = event.file {
        let label = file
            .path
            .split('/')
            .next_back()
            .unwrap_or(&file.path)
            .to_string();
        let file_node = GraphNode::new(EntityType::File, Uuid::new_v4(), label);
        if let Ok(file_id) = graph.add_node(file_node) {
            let rel = match &file.operation {
                sentinel_events::FileOperation::Write | sentinel_events::FileOperation::Create => {
                    RelationshipType::WritesFile
                }
                sentinel_events::FileOperation::Read => RelationshipType::ReadsFile,
                _ => RelationshipType::AssociatedWith,
            };
            let _ = graph.add_edge(&host_id, &file_id, GraphEdge::new(rel));
        }
    }
}
