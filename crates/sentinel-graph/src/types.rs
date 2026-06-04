use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Entity types that can be nodes in the relationship graph
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EntityType {
    Asset,
    Identity,
    Process,
    File,
    NetworkFlow,
    Service,
    Domain,
    RegistryKey,
}

/// A vertex in the SENTINEL relationship graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub node_id: Uuid,
    pub entity_type: EntityType,
    pub entity_ref: Uuid,
    pub display_label: String,
    pub trust_score: Option<u8>,
    pub risk_score: Option<f32>,
    pub is_suspicious: bool,
    pub is_pinned: bool,
    pub last_updated: DateTime<Utc>,
    pub properties: std::collections::HashMap<String, serde_json::Value>,
}

impl GraphNode {
    pub fn new(entity_type: EntityType, entity_ref: Uuid, display_label: String) -> Self {
        Self {
            node_id: Uuid::new_v4(),
            entity_type,
            entity_ref,
            display_label,
            trust_score: None,
            risk_score: None,
            is_suspicious: false,
            is_pinned: false,
            last_updated: Utc::now(),
            properties: std::collections::HashMap::new(),
        }
    }
}

/// Relationship types between graph nodes
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RelationshipType {
    SpawnedBy,
    Spawns,
    WritesFile,
    ReadsFile,
    ExecutesFile,
    InitiatesConnection,
    ConnectsTo,
    AuthenticatesTo,
    RunsAs,
    HostsProcess,
    RunsService,
    BelongsToZone,
    MemberOf,
    GrantsTo,
    ModifiesKey,
    LocatedOn,
    AssociatedWith,
}

/// An edge in the relationship graph connecting two nodes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub edge_id: Uuid,
    pub relationship_type: RelationshipType,
    pub weight: f32,
    pub confidence: f32,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub evidence_refs: Vec<Uuid>,
    pub is_causal: bool,
    pub metadata: std::collections::HashMap<String, serde_json::Value>,
}

impl GraphEdge {
    pub fn new(relationship_type: RelationshipType) -> Self {
        let now = Utc::now();
        Self {
            edge_id: Uuid::new_v4(),
            relationship_type,
            weight: 1.0,
            confidence: 1.0,
            first_seen: now,
            last_seen: now,
            evidence_refs: Vec::new(),
            is_causal: false,
            metadata: std::collections::HashMap::new(),
        }
    }

    pub fn causal(mut self) -> Self {
        self.is_causal = true;
        self
    }
}

/// Query result for graph traversals
#[derive(Debug, Clone)]
pub struct TraversalResult {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<(Uuid, Uuid, GraphEdge)>,
    pub depth: u32,
}
