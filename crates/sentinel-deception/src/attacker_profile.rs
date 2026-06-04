//! Attacker profiling engine — builds comprehensive profiles of attackers from all captured data.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Complete attacker profile assembled from all deception interactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackerProfile {
    /// Unique attacker ID.
    pub attacker_id: Uuid,
    /// First seen timestamp.
    pub first_seen: DateTime<Utc>,
    /// Last seen timestamp.
    pub last_seen: DateTime<Utc>,
    /// Known IP addresses.
    pub ip_addresses: Vec<IpIntelligence>,
    /// Network fingerprint.
    pub network_fingerprint: NetworkFingerprint,
    /// Captured credentials used by attacker.
    pub credentials_used: Vec<CapturedCredential>,
    /// Commands executed across all sessions.
    pub commands_timeline: Vec<CommandEntry>,
    /// Tools identified.
    pub tools_identified: Vec<AttackerTool>,
    /// MITRE ATT&CK techniques observed.
    pub mitre_techniques: Vec<ObservedTechnique>,
    /// Skill level assessment.
    pub skill_assessment: SkillAssessment,
    /// Attack intent classification.
    pub intent: Vec<AttackIntent>,
    /// Total number of interactions.
    pub interaction_count: u32,
    /// Sessions across honeypots.
    pub sessions: Vec<AttackSession>,
    /// Threat score (0–100).
    pub threat_score: u32,
    /// Attribution hints.
    pub attribution: AttributionHints,
}

/// Intelligence gathered about an IP address.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpIntelligence {
    /// IP address.
    pub ip: String,
    /// Geolocation data.
    pub geo: Option<GeoLocation>,
    /// Autonomous System Number.
    pub asn: Option<u32>,
    /// ASN organization name.
    pub asn_org: Option<String>,
    /// ISP name.
    pub isp: Option<String>,
    /// Is this a known VPN/proxy/Tor exit.
    pub is_proxy: bool,
    /// Is this a known hosting provider.
    pub is_hosting: bool,
    /// Reverse DNS.
    pub rdns: Option<String>,
    /// First seen from this IP.
    pub first_seen: DateTime<Utc>,
    /// Last seen from this IP.
    pub last_seen: DateTime<Utc>,
    /// Number of interactions from this IP.
    pub interaction_count: u32,
}

/// Geolocation data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoLocation {
    /// Country code (ISO 3166-1 alpha-2).
    pub country_code: String,
    /// Country name.
    pub country: String,
    /// Region/state.
    pub region: Option<String>,
    /// City.
    pub city: Option<String>,
    /// Latitude.
    pub latitude: Option<f64>,
    /// Longitude.
    pub longitude: Option<f64>,
    /// Timezone.
    pub timezone: Option<String>,
}

/// Network-level fingerprint of the attacker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkFingerprint {
    /// JA3 hash (TLS client fingerprint).
    pub ja3_hash: Option<String>,
    /// JA3S hash (TLS server fingerprint from attacker's tools).
    pub ja3s_hash: Option<String>,
    /// HTTP User-Agent strings observed.
    pub user_agents: Vec<String>,
    /// TCP window size.
    pub tcp_window_size: Option<u32>,
    /// TTL values observed (helps determine OS and hop count).
    pub ttl_values: Vec<u8>,
    /// Operating system fingerprint.
    pub os_fingerprint: Option<String>,
    /// SSH client version strings.
    pub ssh_client_versions: Vec<String>,
    /// Protocol preferences.
    pub protocols_used: Vec<String>,
}

/// Captured credential pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedCredential {
    /// Username.
    pub username: String,
    /// Password (or hash).
    pub password_hash: String,
    /// Service it was used against.
    pub service: String,
    /// When it was used.
    pub timestamp: DateTime<Utc>,
    /// Was it a valid credential (from canary).
    pub is_canary_credential: bool,
    /// Source of the credential (brute force, stolen, default, etc.).
    pub likely_source: CredentialSource,
}

/// How the attacker likely obtained the credential.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CredentialSource {
    /// Brute force / dictionary attack.
    BruteForce,
    /// Default credentials.
    Default,
    /// Stolen from another system.
    Stolen,
    /// From a credential dump.
    CredentialDump,
    /// From a canary token.
    Canary,
    /// Unknown.
    Unknown,
}

/// A command in the attacker's timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandEntry {
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Command executed.
    pub command: String,
    /// Honeypot service.
    pub service: String,
    /// MITRE ATT&CK technique if classified.
    pub mitre_technique: Option<String>,
    /// Tactic category.
    pub tactic: Option<String>,
}

/// An identified attacker tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackerTool {
    /// Tool name.
    pub name: String,
    /// Tool category.
    pub category: ToolCategory,
    /// Version if detected.
    pub version: Option<String>,
    /// Confidence of identification.
    pub confidence: f64,
}

/// Categories of attacker tools.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ToolCategory {
    /// Network scanner (nmap, masscan).
    Scanner,
    /// Exploitation framework (Metasploit, Cobalt Strike).
    ExploitFramework,
    /// Password cracker (hashcat, john).
    PasswordCracker,
    /// Post-exploitation (Mimikatz, BloodHound).
    PostExploitation,
    /// Web scanner (nikto, sqlmap).
    WebScanner,
    /// Tunneling/proxy (chisel, ligolo).
    Tunneling,
    /// Custom/unknown.
    Custom,
}

/// Observed MITRE ATT&CK technique.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedTechnique {
    /// Technique ID (e.g., T1059).
    pub technique_id: String,
    /// Technique name.
    pub technique_name: String,
    /// Tactic.
    pub tactic: String,
    /// Evidence (commands, actions).
    pub evidence: Vec<String>,
    /// First observed.
    pub first_observed: DateTime<Utc>,
    /// Count of observations.
    pub count: u32,
}

/// Assessment of attacker's skill level.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillAssessment {
    /// Overall skill level.
    pub level: SkillLevel,
    /// Indicators supporting the assessment.
    pub indicators: Vec<String>,
    /// Confidence in the assessment.
    pub confidence: f64,
}

/// Skill level categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SkillLevel {
    /// Script kiddie — uses pre-built tools with default settings.
    ScriptKiddie,
    /// Intermediate — customizes tools, basic evasion.
    Intermediate,
    /// Advanced — custom tooling, sophisticated evasion, chained exploits.
    Advanced,
    /// APT-level — custom malware, zero-days, long-term persistence.
    Apt,
}

/// Inferred attack intent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AttackIntent {
    /// Reconnaissance / scanning.
    Reconnaissance,
    /// Credential theft.
    CredentialTheft,
    /// Data exfiltration.
    DataExfiltration,
    /// Ransomware deployment.
    Ransomware,
    /// Cryptomining.
    Cryptomining,
    /// Botnet recruitment.
    Botnet,
    /// Lateral movement.
    LateralMovement,
    /// Destructive attack.
    Destructive,
    /// Espionage.
    Espionage,
    /// Unknown.
    Unknown,
}

/// Attribution hints (not definitive).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributionHints {
    /// Timezone inferred from activity patterns.
    pub inferred_timezone: Option<String>,
    /// Language hints from commands/tools.
    pub language_hints: Vec<String>,
    /// Known threat group similarities.
    pub threat_group_similarities: Vec<String>,
    /// Working hours pattern.
    pub working_hours: Option<WorkingHours>,
}

/// Inferred working hours pattern.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkingHours {
    /// Most active hours (UTC).
    pub peak_hours: Vec<u8>,
    /// Most active days.
    pub peak_days: Vec<String>,
    /// Inferred timezone offset from UTC.
    pub timezone_offset: Option<i8>,
}

/// Attack session across a honeypot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackSession {
    /// Session ID.
    pub session_id: Uuid,
    /// Honeypot service.
    pub service: String,
    /// Start time.
    pub start_time: DateTime<Utc>,
    /// End time.
    pub end_time: Option<DateTime<Utc>>,
    /// Source IP.
    pub source_ip: String,
    /// Commands in this session.
    pub command_count: u32,
    /// Files accessed.
    pub files_accessed: Vec<String>,
    /// Data exfiltrated (bytes).
    pub bytes_exfiltrated: u64,
}

/// Assess attacker skill from observed behavior.
pub fn assess_skill(commands: &[&str], tools: &[&str]) -> SkillAssessment {
    let mut indicators = Vec::new();
    let mut score: u32 = 0;

    let advanced_tools = ["cobalt", "empire", "custom", "0day", "rootkit"];
    let intermediate_tools = ["metasploit", "mimikatz", "bloodhound", "crackmapexec"];
    let basic_tools = ["nmap", "hydra", "sqlmap", "nikto"];

    for tool in tools {
        let lower = tool.to_lowercase();
        if advanced_tools.iter().any(|t| lower.contains(t)) {
            score += 3;
            indicators.push(format!("Advanced tool: {tool}"));
        } else if intermediate_tools.iter().any(|t| lower.contains(t)) {
            score += 2;
            indicators.push(format!("Intermediate tool: {tool}"));
        } else if basic_tools.iter().any(|t| lower.contains(t)) {
            score += 1;
            indicators.push(format!("Basic tool: {tool}"));
        }
    }

    // Check for evasion techniques
    for cmd in commands {
        let lower = cmd.to_lowercase();
        if lower.contains("history -c") || lower.contains("unset histfile") || lower.contains("shred") {
            score += 2;
            indicators.push("Anti-forensics behavior detected".to_string());
        }
        if lower.contains("base64") || lower.contains("-enc") {
            score += 1;
            indicators.push("Encoded commands used".to_string());
        }
    }

    let level = match score {
        0..=2 => SkillLevel::ScriptKiddie,
        3..=5 => SkillLevel::Intermediate,
        6..=8 => SkillLevel::Advanced,
        _ => SkillLevel::Apt,
    };

    let confidence = f64::min(0.3 + (commands.len() as f64 * 0.05) + (tools.len() as f64 * 0.1), 0.95);

    SkillAssessment { level, indicators, confidence }
}

/// Infer attack intent from observed behavior.
pub fn infer_intent(commands: &[&str], files_accessed: &[&str]) -> Vec<AttackIntent> {
    let mut intents = Vec::new();
    let all = commands.iter().chain(files_accessed.iter()).map(|s| s.to_lowercase()).collect::<Vec<_>>();

    if all.iter().any(|c| c.contains("shadow") || c.contains("passwd") || c.contains("mimikatz") || c.contains("hashdump")) {
        intents.push(AttackIntent::CredentialTheft);
    }
    if all.iter().any(|c| c.contains("scp ") || c.contains("exfil") || c.contains("curl") && c.contains("POST")) {
        intents.push(AttackIntent::DataExfiltration);
    }
    if all.iter().any(|c| c.contains("encrypt") || c.contains("ransom") || c.contains(".locked")) {
        intents.push(AttackIntent::Ransomware);
    }
    if all.iter().any(|c| c.contains("xmrig") || c.contains("minerd") || c.contains("cryptonight")) {
        intents.push(AttackIntent::Cryptomining);
    }
    if all.iter().any(|c| c.contains("ssh ") || c.contains("psexec") || c.contains("wmiexec")) {
        intents.push(AttackIntent::LateralMovement);
    }
    if all.iter().any(|c| c.contains("nmap") || c.contains("masscan") || c.contains("enum")) {
        intents.push(AttackIntent::Reconnaissance);
    }

    if intents.is_empty() { intents.push(AttackIntent::Unknown); }
    intents
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_skill_assessment_basic() {
        let assessment = assess_skill(&["whoami", "ls -la"], &["nmap"]);
        assert_eq!(assessment.level, SkillLevel::ScriptKiddie);
    }

    #[test]
    fn test_skill_assessment_advanced() {
        let assessment = assess_skill(
            &["history -c", "base64 -d payload"],
            &["cobalt strike", "mimikatz", "bloodhound"],
        );
        assert!(assessment.level == SkillLevel::Advanced || assessment.level == SkillLevel::Apt);
    }

    #[test]
    fn test_intent_credential_theft() {
        let intents = infer_intent(&["cat /etc/shadow"], &["/etc/passwd"]);
        assert!(intents.contains(&AttackIntent::CredentialTheft));
    }

    #[test]
    fn test_intent_recon() {
        let intents = infer_intent(&["nmap -sS 192.168.1.0/24"], &[]);
        assert!(intents.contains(&AttackIntent::Reconnaissance));
    }

    #[test]
    fn test_intent_cryptomining() {
        let intents = infer_intent(&["wget xmrig.tar.gz"], &[]);
        assert!(intents.contains(&AttackIntent::Cryptomining));
    }
}
