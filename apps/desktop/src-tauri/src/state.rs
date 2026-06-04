use sentinel_graph::GraphEngine;
use sentinel_storage::SqliteStore;
use std::sync::Mutex;

pub struct AppState {
    pub db: Mutex<SqliteStore>,
    pub graph: Mutex<GraphEngine>,
}

impl AppState {
    pub fn new(db: SqliteStore, graph: GraphEngine) -> Self {
        Self {
            db: Mutex::new(db),
            graph: Mutex::new(graph),
        }
    }
}
