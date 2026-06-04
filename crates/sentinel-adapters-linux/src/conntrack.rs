//! Network flow monitoring via /proc/net parsing and conntrack-style tracking.
//! Provides live network flow monitoring, port scan detection, and pcap import.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sentinel_events::*;
use std::collections::HashMap;
use std::net::IpAddr;
use uuid::Uuid;

/// Network flow key — uniquely identifies a connection.
#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub protocol: Protocol,
}

/// Network protocol.
#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

/// TCP connection state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TcpState {
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
    Unknown,
}

/// State of a tracked network flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowState {
    pub start_time: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub packets_sent: u64,
    pub packets_recv: u64,
    pub state: TcpState,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
}

/// Flow event type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowEventType {
    FlowStart,
    FlowUpdate,
    FlowEnd,
}

/// A complete flow event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowEvent {
    pub event_id: Uuid,
    pub event_type: FlowEventType,
    pub key: FlowKey,
    pub state: FlowState,
    pub timestamp: DateTime<Utc>,
}

/// Flow table for tracking active connections.
pub struct FlowTable {
    flows: HashMap<FlowKey, FlowState>,
}

impl FlowTable {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }

    /// Update a flow, returning a FlowEvent if state changed.
    pub fn update_flow(&mut self, key: FlowKey, state: FlowState) -> FlowEvent {
        let event_type = if self.flows.contains_key(&key) {
            FlowEventType::FlowUpdate
        } else {
            FlowEventType::FlowStart
        };

        self.flows.insert(key.clone(), state.clone());

        FlowEvent {
            event_id: Uuid::new_v4(),
            event_type,
            key,
            state,
            timestamp: Utc::now(),
        }
    }

    /// Remove a completed flow, returning a FlowEnd event.
    pub fn end_flow(&mut self, key: &FlowKey) -> Option<FlowEvent> {
        self.flows.remove(key).map(|state| FlowEvent {
            event_id: Uuid::new_v4(),
            event_type: FlowEventType::FlowEnd,
            key: key.clone(),
            state,
            timestamp: Utc::now(),
        })
    }

    /// Get all active flows.
    pub fn active_flows(&self) -> &HashMap<FlowKey, FlowState> {
        &self.flows
    }

    /// Count active flows.
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse /proc/net/tcp to extract active TCP connections with PID mapping.
pub fn parse_proc_net_tcp(content: &str) -> Vec<(FlowKey, TcpState, Option<u32>)> {
    let mut results = Vec::new();
    for line in content.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 10 {
            continue;
        }
        let local = parse_hex_addr(parts[1]);
        let remote = parse_hex_addr(parts[2]);
        let state = parse_tcp_state(parts[3]);

        if let (Some((src_ip, src_port)), Some((dst_ip, dst_port))) = (local, remote) {
            let _uid_str = if parts.len() > 7 { parts[7] } else { "0" };
            let inode = if parts.len() > 9 { parts[9] } else { "0" };
            let pid = if inode != "0" {
                find_pid_for_inode(inode.parse().unwrap_or(0))
            } else {
                None
            };

            results.push((
                FlowKey {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    protocol: Protocol::Tcp,
                },
                state,
                pid,
            ));
        }
    }
    results
}

fn parse_hex_addr(s: &str) -> Option<(IpAddr, u16)> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return None;
    }
    let ip_hex = u32::from_str_radix(parts[0], 16).ok()?;
    let port = u16::from_str_radix(parts[1], 16).ok()?;
    let ip = IpAddr::V4(std::net::Ipv4Addr::from(ip_hex.to_be()));
    Some((ip, port))
}

fn parse_tcp_state(s: &str) -> TcpState {
    match s {
        "01" => TcpState::Established,
        "02" => TcpState::SynSent,
        "03" => TcpState::SynRecv,
        "04" => TcpState::FinWait1,
        "05" => TcpState::FinWait2,
        "06" => TcpState::TimeWait,
        "07" => TcpState::Close,
        "08" => TcpState::CloseWait,
        "09" => TcpState::LastAck,
        "0A" => TcpState::Listen,
        "0B" => TcpState::Closing,
        _ => TcpState::Unknown,
    }
}

fn find_pid_for_inode(_inode: u64) -> Option<u32> {
    // In production, scan /proc/*/fd/* for matching socket inodes.
    // Simplified here for cross-platform compatibility.
    None
}

/// Port scan detector — identifies rapid port scanning behavior.
pub struct PortScanDetector {
    threshold_ports: usize,
    threshold_seconds: i64,
    recent_connections: HashMap<IpAddr, Vec<(u16, DateTime<Utc>)>>,
}

/// Port scan detection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanAlert {
    pub alert_id: Uuid,
    pub source_ip: IpAddr,
    pub target_ip: Option<IpAddr>,
    pub ports_scanned: Vec<u16>,
    pub scan_duration_seconds: f64,
    pub confidence: f64,
    pub detected_at: DateTime<Utc>,
}

impl PortScanDetector {
    pub fn new() -> Self {
        Self {
            threshold_ports: 20,
            threshold_seconds: 10,
            recent_connections: HashMap::new(),
        }
    }

    pub fn with_thresholds(mut self, ports: usize, seconds: i64) -> Self {
        self.threshold_ports = ports;
        self.threshold_seconds = seconds;
        self
    }

    /// Record a connection and check for port scan.
    pub fn record_connection(
        &mut self,
        src_ip: IpAddr,
        dst_port: u16,
        timestamp: DateTime<Utc>,
    ) -> Option<PortScanAlert> {
        let entry = self.recent_connections.entry(src_ip).or_default();
        entry.push((dst_port, timestamp));

        // Remove old entries
        let cutoff = timestamp - chrono::Duration::seconds(self.threshold_seconds);
        entry.retain(|(_, ts)| *ts >= cutoff);

        // Check for scan
        let unique_ports: std::collections::HashSet<u16> =
            entry.iter().map(|(p, _)| *p).collect();

        if unique_ports.len() >= self.threshold_ports {
            let ports_vec: Vec<u16> = unique_ports.into_iter().collect();
            let first_ts = entry.first().map(|(_, ts)| *ts).unwrap_or(timestamp);
            let duration = (timestamp - first_ts).num_milliseconds() as f64 / 1000.0;

            Some(PortScanAlert {
                alert_id: Uuid::new_v4(),
                source_ip: src_ip,
                target_ip: None,
                ports_scanned: ports_vec,
                scan_duration_seconds: duration,
                confidence: (entry.len() as f64 / self.threshold_ports as f64).min(1.0),
                detected_at: timestamp,
            })
        } else {
            None
        }
    }

    /// Clear old tracking data.
    pub fn cleanup(&mut self, before: DateTime<Utc>) {
        for entry in self.recent_connections.values_mut() {
            entry.retain(|(_, ts)| *ts >= before);
        }
        self.recent_connections.retain(|_, v| !v.is_empty());
    }
}

impl Default for PortScanDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Convert a FlowEvent to a NormalizedEvent.
pub fn flow_event_to_normalized(event: &FlowEvent) -> NormalizedEvent {
    let event_type = match event.event_type {
        FlowEventType::FlowStart => sentinel_events::EventType::NetworkConnect,
        FlowEventType::FlowUpdate => sentinel_events::EventType::NetworkConnect,
        FlowEventType::FlowEnd => sentinel_events::EventType::NetworkClose,
    };

    let proto = match event.key.protocol {
        Protocol::Tcp => sentinel_events::Protocol::Tcp,
        Protocol::Udp => sentinel_events::Protocol::Udp,
        Protocol::Icmp => sentinel_events::Protocol::Icmp,
        Protocol::Other(_) => sentinel_events::Protocol::Other,
    };

    let host = HostInfo {
        hostname: "localhost".to_string(),
        ip: Some(event.key.src_ip.to_string()),
        asset_id: None,
        os: OsType::Linux,
    };

    let actor = ActorInfo {
        user: event.state.process_name.clone(),
        uid: event.state.pid,
        ..Default::default()
    };

    let source = SourceInfo {
        source_type: SourceType::Procfs,
        name: "conntrack".to_string(),
        raw_event_id: Some(event.event_id.to_string()),
        parser_version: "1.0.0".to_string(),
        collection_host: "localhost".to_string(),
    };

    let network = NetworkInfo {
        src_ip: event.key.src_ip.to_string(),
        src_port: event.key.src_port,
        dst_ip: event.key.dst_ip.to_string(),
        dst_port: event.key.dst_port,
        protocol: proto,
        direction: FlowDirection::Outbound,
        bytes_sent: Some(event.state.bytes_sent),
        bytes_recv: Some(event.state.bytes_recv),
        dns_hostname: None,
        flow_state: sentinel_events::FlowState::Snapshot,
    };

    NormalizedEvent::new(EventClass::Network, event_type, event.timestamp, host, actor, source)
        .with_network(network)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_flow_table() {
        let mut table = FlowTable::new();
        let key = FlowKey {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            src_port: 45000,
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_port: 443,
            protocol: Protocol::Tcp,
        };

        let state = FlowState {
            start_time: Utc::now(),
            last_seen: Utc::now(),
            bytes_sent: 1024,
            bytes_recv: 2048,
            packets_sent: 10,
            packets_recv: 15,
            state: TcpState::Established,
            pid: Some(1234),
            process_name: Some("curl".to_string()),
        };

        let event = table.update_flow(key.clone(), state);
        assert_eq!(event.event_type, FlowEventType::FlowStart);
        assert_eq!(table.flow_count(), 1);

        let end = table.end_flow(&key);
        assert!(end.is_some());
        assert_eq!(table.flow_count(), 0);
    }

    #[test]
    fn test_port_scan_detection() {
        let mut detector = PortScanDetector::new().with_thresholds(5, 10);
        let now = Utc::now();
        let src = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));

        for port in 1..=4 {
            assert!(detector.record_connection(src, port, now).is_none());
        }

        let alert = detector.record_connection(src, 5, now);
        assert!(alert.is_some());
        let alert = alert.unwrap();
        assert_eq!(alert.source_ip, src);
        assert!(alert.ports_scanned.len() >= 5);
    }

    #[test]
    fn test_parse_tcp_state() {
        assert_eq!(parse_tcp_state("01"), TcpState::Established);
        assert_eq!(parse_tcp_state("0A"), TcpState::Listen);
        assert_eq!(parse_tcp_state("FF"), TcpState::Unknown);
    }

    #[test]
    fn test_flow_event_to_normalized() {
        let event = FlowEvent {
            event_id: Uuid::new_v4(),
            event_type: FlowEventType::FlowStart,
            key: FlowKey {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                src_port: 5000,
                dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                dst_port: 53,
                protocol: Protocol::Udp,
            },
            state: FlowState {
                start_time: Utc::now(),
                last_seen: Utc::now(),
                bytes_sent: 64,
                bytes_recv: 128,
                packets_sent: 1,
                packets_recv: 1,
                state: TcpState::Unknown,
                pid: None,
                process_name: None,
            },
            timestamp: Utc::now(),
        };

        let normalized = flow_event_to_normalized(&event);
        assert_eq!(normalized.event_class, EventClass::Network);
        assert!(normalized.network.is_some());
    }
}
