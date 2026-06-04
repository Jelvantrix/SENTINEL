use crate::engine::GraphEngine;
use crate::types::*;
use crate::error::Result;
use sentinel_events::NormalizedEvent;
use std::collections::HashMap;
use uuid::Uuid;

/// Graph builder — constructs the relationship graph from normalized events.
/// Extracts entities, creates nodes, and infers edges.
pub struct GraphBuilder {
    engine: GraphEngine,
    hostname_nodes: HashMap<String, Uuid>,
    process_nodes: HashMap<(String, u32), Uuid>, // (hostname, pid) -> node_id
    file_nodes: HashMap<String, Uuid>,
    identity_nodes: HashMap<String, Uuid>,
    network_nodes: HashMap<String, Uuid>,
}

impl GraphBuilder {
    pub fn new() -> Self {
        Self {
            engine: GraphEngine::new(),
            hostname_nodes: HashMap::new(),
            process_nodes: HashMap::new(),
            file_nodes: HashMap::new(),
            identity_nodes: HashMap::new(),
            network_nodes: HashMap::new(),
        }
    }

    /// Process a normalized event and add relevant nodes/edges to the graph
    pub fn process_event(&mut self, event: &NormalizedEvent) -> Result<Vec<Uuid>> {
        let mut created_nodes = Vec::new();

        // Ensure host node exists
        let host_node_id = self.ensure_host_node(&event.host.hostname)?;
        created_nodes.push(host_node_id);

        // Handle identity/actor
        if let Some(ref user) = event.actor.user {
            let identity_node_id = self.ensure_identity_node(user)?;
            created_nodes.push(identity_node_id);

            // Identity authenticates to host
            let _ = self.engine.add_edge(
                &identity_node_id,
                &host_node_id,
                GraphEdge::new(RelationshipType::AuthenticatesTo),
            );
        }

        // Handle process events
        if let Some(ref proc) = event.process {
            let proc_key = (event.host.hostname.clone(), proc.pid);
            let proc_node_id = if let Some(id) = self.process_nodes.get(&proc_key) {
                *id
            } else {
                let node = GraphNode::new(
                    EntityType::Process,
                    proc.process_id,
                    format!("{} (PID {})", proc.executable, proc.pid),
                );
                let id = node.node_id;
                self.engine.add_node(node)?;
                self.process_nodes.insert(proc_key, id);
                id
            };
            created_nodes.push(proc_node_id);

            // Process runs on host
            let _ = self.engine.add_edge(
                &host_node_id,
                &proc_node_id,
                GraphEdge::new(RelationshipType::HostsProcess),
            );

            // Process runs as identity
            if let Some(ref user) = event.actor.user {
                if let Some(id) = self.identity_nodes.get(user) {
                    let _ = self.engine.add_edge(
                        &proc_node_id,
                        id,
                        GraphEdge::new(RelationshipType::RunsAs),
                    );
                }
            }

            // Parent-child relationship
            if proc.ppid > 0 {
                let parent_key = (event.host.hostname.clone(), proc.ppid);
                if let Some(parent_id) = self.process_nodes.get(&parent_key) {
                    let _ = self.engine.add_edge(
                        parent_id,
                        &proc_node_id,
                        GraphEdge::new(RelationshipType::Spawns).causal(),
                    );
                }
            }
        }

        // Handle file events
        if let Some(ref file) = event.file {
            let file_node_id = self.ensure_file_node(&file.path)?;
            created_nodes.push(file_node_id);

            // Link process to file
            if let Some(ref proc) = event.process {
                let proc_key = (event.host.hostname.clone(), proc.pid);
                if let Some(proc_id) = self.process_nodes.get(&proc_key) {
                    let rel = match event.event_type {
                        sentinel_events::EventType::FileWrite | sentinel_events::EventType::FileCreate => {
                            RelationshipType::WritesFile
                        }
                        sentinel_events::EventType::FileRead => RelationshipType::ReadsFile,
                        _ => RelationshipType::AssociatedWith,
                    };
                    let _ = self.engine.add_edge(
                        proc_id,
                        &file_node_id,
                        GraphEdge::new(rel),
                    );
                }
            }
        }

        // Handle network events
        if let Some(ref net) = event.network {
            let net_label = format!("{}:{}", net.dst_ip, net.dst_port);
            let net_node_id = self.ensure_network_node(&net_label)?;
            created_nodes.push(net_node_id);

            // Link process to network destination
            if let Some(ref proc) = event.process {
                let proc_key = (event.host.hostname.clone(), proc.pid);
                if let Some(proc_id) = self.process_nodes.get(&proc_key) {
                    let _ = self.engine.add_edge(
                        proc_id,
                        &net_node_id,
                        GraphEdge::new(RelationshipType::InitiatesConnection),
                    );
                }
            }

            // Host connects to network destination
            let _ = self.engine.add_edge(
                &host_node_id,
                &net_node_id,
                GraphEdge::new(RelationshipType::ConnectsTo),
            );
        }

        Ok(created_nodes)
    }

    /// Get the built graph engine (consuming the builder)
    pub fn build(self) -> GraphEngine {
        self.engine
    }

    /// Get a reference to the internal graph engine
    pub fn engine(&self) -> &GraphEngine {
        &self.engine
    }

    fn ensure_host_node(&mut self, hostname: &str) -> Result<Uuid> {
        if let Some(id) = self.hostname_nodes.get(hostname) {
            Ok(*id)
        } else {
            let node = GraphNode::new(
                EntityType::Asset,
                Uuid::new_v4(),
                hostname.to_string(),
            );
            let id = node.node_id;
            self.engine.add_node(node)?;
            self.hostname_nodes.insert(hostname.to_string(), id);
            Ok(id)
        }
    }

    fn ensure_identity_node(&mut self, name: &str) -> Result<Uuid> {
        if let Some(id) = self.identity_nodes.get(name) {
            Ok(*id)
        } else {
            let node = GraphNode::new(
                EntityType::Identity,
                Uuid::new_v4(),
                name.to_string(),
            );
            let id = node.node_id;
            self.engine.add_node(node)?;
            self.identity_nodes.insert(name.to_string(), id);
            Ok(id)
        }
    }

    fn ensure_file_node(&mut self, path: &str) -> Result<Uuid> {
        if let Some(id) = self.file_nodes.get(path) {
            Ok(*id)
        } else {
            let node = GraphNode::new(
                EntityType::File,
                Uuid::new_v4(),
                path.to_string(),
            );
            let id = node.node_id;
            self.engine.add_node(node)?;
            self.file_nodes.insert(path.to_string(), id);
            Ok(id)
        }
    }

    fn ensure_network_node(&mut self, label: &str) -> Result<Uuid> {
        if let Some(id) = self.network_nodes.get(label) {
            Ok(*id)
        } else {
            let node = GraphNode::new(
                EntityType::NetworkFlow,
                Uuid::new_v4(),
                label.to_string(),
            );
            let id = node.node_id;
            self.engine.add_node(node)?;
            self.network_nodes.insert(label.to_string(), id);
            Ok(id)
        }
    }
}

impl Default for GraphBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_events::*;
    use chrono::Utc;

    fn make_process_event(hostname: &str, pid: u32, ppid: u32, exe: &str) -> NormalizedEvent {
        NormalizedEvent::new(
            EventClass::Process,
            EventType::ProcessStart,
            Utc::now(),
            HostInfo { hostname: hostname.to_string(), ip: None, asset_id: None, os: OsType::Linux },
            ActorInfo { user: Some("root".to_string()), ..Default::default() },
            SourceInfo {
                source_type: SourceType::LinuxAudit,
                name: "test".to_string(),
                raw_event_id: None,
                parser_version: "1.0.0".to_string(),
                collection_host: hostname.to_string(),
            },
        )
        .with_process(ProcessInfo {
            pid,
            ppid,
            process_id: Uuid::new_v4(),
            parent_process_id: None,
            executable: exe.to_string(),
            command_line: exe.to_string(),
            working_directory: None,
            start_time: Some(Utc::now()),
            file_hash_sha256: None,
            is_elevated: false,
            ancestry_depth: 0,
        })
    }

    #[test]
    fn test_graph_builder_process() {
        let mut builder = GraphBuilder::new();

        let event1 = make_process_event("host1", 1, 0, "/sbin/init");
        let event2 = make_process_event("host1", 100, 1, "/usr/bin/bash");

        builder.process_event(&event1).unwrap();
        builder.process_event(&event2).unwrap();

        let engine = builder.build();
        assert!(engine.node_count() >= 3); // host + 2 processes + identity
    }
}
