use crate::state::AppState;
use serde::Serialize;
use tauri::State;

#[derive(Debug, Serialize)]
pub struct GraphNodeResponse {
    pub id: String,
    pub label: String,
    pub entity_type: String,
    pub entity_ref: String,
    pub trust_score: Option<u8>,
    pub risk_score: Option<f32>,
    pub is_suspicious: bool,
    pub x: Option<f64>,
    pub y: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct GraphEdgeResponse {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relationship_type: String,
    pub weight: f32,
    pub is_causal: bool,
    pub label: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct GraphDataResponse {
    pub nodes: Vec<GraphNodeResponse>,
    pub edges: Vec<GraphEdgeResponse>,
}

#[tauri::command]
pub fn get_graph_data(state: State<'_, AppState>) -> Result<GraphDataResponse, String> {
    let graph = state.graph.lock().map_err(|e| e.to_string())?;

    let all_nodes: Vec<GraphNodeResponse> = graph
        .all_nodes()
        .map(|n| GraphNodeResponse {
            id: n.node_id.to_string(),
            label: n.display_label.clone(),
            entity_type: format!("{:?}", n.entity_type).to_lowercase(),
            entity_ref: n.entity_ref.to_string(),
            trust_score: n.trust_score,
            risk_score: n.risk_score,
            is_suspicious: n.is_suspicious,
            x: None,
            y: None,
        })
        .collect();

    let all_edges: Vec<GraphEdgeResponse> = graph
        .all_edges()
        .iter()
        .map(|(src, tgt, e)| GraphEdgeResponse {
            id: e.edge_id.to_string(),
            source: src.to_string(),
            target: tgt.to_string(),
            relationship_type: format!("{:?}", e.relationship_type),
            weight: e.weight,
            is_causal: e.is_causal,
            label: Some(format!("{:?}", e.relationship_type)),
        })
        .collect();

    Ok(GraphDataResponse {
        nodes: all_nodes,
        edges: all_edges,
    })
}

#[tauri::command]
pub fn get_process_ancestry(
    process_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<GraphNodeResponse>, String> {
    let graph = state.graph.lock().map_err(|e| e.to_string())?;
    let uuid = uuid::Uuid::parse_str(&process_id).map_err(|e| e.to_string())?;

    let chain = graph.ancestry_chain(&uuid).map_err(|e| e.to_string())?;
    Ok(chain
        .iter()
        .map(|n| GraphNodeResponse {
            id: n.node_id.to_string(),
            label: n.display_label.clone(),
            entity_type: format!("{:?}", n.entity_type).to_lowercase(),
            entity_ref: n.entity_ref.to_string(),
            trust_score: n.trust_score,
            risk_score: n.risk_score,
            is_suspicious: n.is_suspicious,
            x: None,
            y: None,
        })
        .collect())
}
