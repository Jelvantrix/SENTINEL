//! Threat Hunting Query Language (THQL) — a domain-specific query language for threat hunting.

pub mod parser;
pub mod executor;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ThqlAst {
    Select { fields: Vec<String>, source: String, filter: Option<Box<ThqlExpr>>, limit: Option<usize> },
    Ancestry { pid: u32, depth: Option<u32> },
    Neighborhood { entity_id: String, depth: u32 },
    FirstSeen { value: String },
    SinceBaseline { entity: String, metric: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ThqlExpr {
    Eq(String, String),
    Contains(String, String),
    Gt(String, f64),
    Lt(String, f64),
    And(Box<ThqlExpr>, Box<ThqlExpr>),
    Or(Box<ThqlExpr>, Box<ThqlExpr>),
    Not(Box<ThqlExpr>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HuntResult {
    pub hunt_id: Uuid,
    pub query: String,
    pub result_count: usize,
    pub results: Vec<serde_json::Value>,
    pub execution_time_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedHunt {
    pub id: Uuid,
    pub name: String,
    pub query: String,
    pub description: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Completion {
    pub text: String,
    pub completion_type: CompletionType,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompletionType { Keyword, Function, Field, Source }
