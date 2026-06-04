//! DNS intelligence — record analysis, zone transfer detection, DNS history.

use serde::{Deserialize, Serialize};

/// DNS record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    /// Domain name.
    pub name: String,
    /// Record type.
    pub record_type: DnsRecordType,
    /// Record value.
    pub value: String,
    /// TTL.
    pub ttl: u32,
}

/// DNS record types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DnsRecordType {
    /// A record.
    A,
    /// AAAA record.
    Aaaa,
    /// CNAME record.
    Cname,
    /// MX record.
    Mx,
    /// NS record.
    Ns,
    /// TXT record.
    Txt,
    /// SOA record.
    Soa,
    /// SRV record.
    Srv,
    /// PTR record.
    Ptr,
    /// CAA record.
    Caa,
}

/// DNS security findings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsSecurityFinding {
    /// Finding type.
    pub finding_type: DnsFindingType,
    /// Description.
    pub description: String,
    /// Severity (1-10).
    pub severity: u8,
}

/// Types of DNS security findings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DnsFindingType {
    /// Zone transfer allowed.
    ZoneTransferAllowed,
    /// Missing SPF record.
    MissingSPF,
    /// Missing DMARC record.
    MissingDMARC,
    /// Missing DNSSEC.
    MissingDNSSEC,
    /// Dangling CNAME.
    DanglingCname,
    /// Subdomain takeover possible.
    SubdomainTakeover,
    /// Internal IP leaked.
    InternalIpLeak,
}

/// Analyze DNS records for security issues.
pub fn analyze_dns_security(records: &[DnsRecord]) -> Vec<DnsSecurityFinding> {
    let mut findings = Vec::new();

    let has_spf = records.iter().any(|r| r.record_type == DnsRecordType::Txt && r.value.contains("v=spf1"));
    let has_dmarc = records.iter().any(|r| r.record_type == DnsRecordType::Txt && r.value.contains("v=DMARC1"));

    if !has_spf {
        findings.push(DnsSecurityFinding {
            finding_type: DnsFindingType::MissingSPF,
            description: "No SPF record — email spoofing possible".into(),
            severity: 7,
        });
    }
    if !has_dmarc {
        findings.push(DnsSecurityFinding {
            finding_type: DnsFindingType::MissingDMARC,
            description: "No DMARC record — email authentication not enforced".into(),
            severity: 6,
        });
    }

    // Check for internal IP leaks
    for record in records {
        if record.record_type == DnsRecordType::A {
            if record.value.starts_with("10.") || record.value.starts_with("192.168.") || record.value.starts_with("172.") {
                findings.push(DnsSecurityFinding {
                    finding_type: DnsFindingType::InternalIpLeak,
                    description: format!("Internal IP {} exposed in DNS for {}", record.value, record.name),
                    severity: 5,
                });
            }
        }
    }

    // Check for subdomain takeover indicators
    let takeover_cnames = ["s3.amazonaws.com", "herokuapp.com", "ghost.io", "github.io",
        "azurewebsites.net", "cloudfront.net", "elasticbeanstalk.com", "unbouncepages.com"];
    for record in records {
        if record.record_type == DnsRecordType::Cname {
            if takeover_cnames.iter().any(|c| record.value.contains(c)) {
                findings.push(DnsSecurityFinding {
                    finding_type: DnsFindingType::SubdomainTakeover,
                    description: format!("{} points to {} — potential subdomain takeover", record.name, record.value),
                    severity: 8,
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_missing_email_security() {
        let records = vec![DnsRecord { name: "example.com".into(), record_type: DnsRecordType::A, value: "93.184.216.34".into(), ttl: 3600 }];
        let findings = analyze_dns_security(&records);
        assert!(findings.iter().any(|f| f.finding_type == DnsFindingType::MissingSPF));
        assert!(findings.iter().any(|f| f.finding_type == DnsFindingType::MissingDMARC));
    }

    #[test]
    fn test_internal_ip_leak() {
        let records = vec![DnsRecord { name: "internal.example.com".into(), record_type: DnsRecordType::A, value: "192.168.1.100".into(), ttl: 300 }];
        let findings = analyze_dns_security(&records);
        assert!(findings.iter().any(|f| f.finding_type == DnsFindingType::InternalIpLeak));
    }

    #[test]
    fn test_subdomain_takeover() {
        let records = vec![DnsRecord { name: "old.example.com".into(), record_type: DnsRecordType::Cname, value: "old.herokuapp.com".into(), ttl: 300 }];
        let findings = analyze_dns_security(&records);
        assert!(findings.iter().any(|f| f.finding_type == DnsFindingType::SubdomainTakeover));
    }
}
