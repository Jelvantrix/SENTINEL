//! Event Tracing for Windows (ETW) consumer.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwSession {
    pub session_name: String,
    pub providers: Vec<EtwProvider>,
    pub buffer_size_kb: u32,
    pub max_file_size_mb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwProvider {
    pub guid: String,
    pub name: String,
    pub keywords: u64,
    pub level: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwEvent {
    pub provider_guid: String,
    pub event_id: u16,
    pub opcode: u8,
    pub level: u8,
    pub keywords: u64,
    pub timestamp: u64,
    pub process_id: u32,
    pub thread_id: u32,
    pub properties: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwSessionConfig {
    pub name: String,
    pub providers: Vec<EtwProvider>,
}

impl EtwSessionConfig {
    pub fn security_focused() -> Self {
        Self {
            name: "SentinelSecurity".to_string(),
            providers: vec![
                EtwProvider { guid: "{54849625-5478-4994-A5BA-3E3B0328C30D}".to_string(), name: "Microsoft-Windows-Security-Auditing".to_string(), keywords: 0xFFFFFFFF, level: 5 },
                EtwProvider { guid: "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}".to_string(), name: "Microsoft-Windows-Kernel-Process".to_string(), keywords: 0x10, level: 5 },
                EtwProvider { guid: "{EDD08927-9CC4-4E65-B970-C2560FB5C289}".to_string(), name: "Microsoft-Windows-Kernel-File".to_string(), keywords: 0x10, level: 5 },
                EtwProvider { guid: "{7DD42A49-5329-4832-8DFD-43D979153A88}".to_string(), name: "Microsoft-Windows-Kernel-Network".to_string(), keywords: 0x10, level: 5 },
            ],
        }
    }
}

/// Parse ETW event from XML format.
pub fn parse_etw_xml(xml: &str) -> Option<EtwEvent> {
    if !xml.contains("<Event") { return None; }
    let event_id: u16 = extract_xml_field(xml, "EventID")?.parse().ok()?;
    let process_id: u32 = extract_xml_field(xml, "ProcessID").and_then(|s| s.parse().ok()).unwrap_or(0);

    Some(EtwEvent {
        provider_guid: extract_xml_field(xml, "Provider Name").unwrap_or_default(),
        event_id, opcode: 0, level: 0, keywords: 0, timestamp: 0,
        process_id, thread_id: 0, properties: Vec::new(),
    })
}

fn extract_xml_field(xml: &str, field: &str) -> Option<String> {
    let start_tag = format!("<{}", field);
    let pos = xml.find(&start_tag)?;
    let value_start = xml[pos..].find('>')? + pos + 1;
    let value_end = xml[value_start..].find('<')? + value_start;
    Some(xml[value_start..value_end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_focused_config() {
        let config = EtwSessionConfig::security_focused();
        assert!(config.providers.len() >= 4);
    }
}
