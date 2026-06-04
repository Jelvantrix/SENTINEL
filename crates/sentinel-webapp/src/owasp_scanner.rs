//! OWASP Top 10 vulnerability scanner.

use serde::{Deserialize, Serialize};

/// OWASP finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwaspFinding {
    /// OWASP category.
    pub category: OwaspCategory,
    /// Finding title.
    pub title: String,
    /// Description.
    pub description: String,
    /// Severity.
    pub severity: Severity,
    /// Affected URL.
    pub url: String,
    /// Evidence.
    pub evidence: String,
    /// Remediation.
    pub remediation: String,
}

/// OWASP Top 10 (2021).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OwaspCategory {
    /// A01: Broken Access Control.
    BrokenAccessControl,
    /// A02: Cryptographic Failures.
    CryptographicFailures,
    /// A03: Injection.
    Injection,
    /// A04: Insecure Design.
    InsecureDesign,
    /// A05: Security Misconfiguration.
    SecurityMisconfiguration,
    /// A06: Vulnerable Components.
    VulnerableComponents,
    /// A07: Auth Failures.
    AuthenticationFailures,
    /// A08: Software Integrity.
    SoftwareIntegrity,
    /// A09: Logging Failures.
    LoggingFailures,
    /// A10: SSRF.
    Ssrf,
}

/// Severity levels.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Severity { Critical, High, Medium, Low, Info }

/// SQL injection test payloads.
pub fn sqli_payloads() -> Vec<(&'static str, &'static str)> {
    vec![
        ("' OR '1'='1", "Classic OR injection"),
        ("' OR '1'='1' --", "OR injection with comment"),
        ("' UNION SELECT NULL--", "UNION-based injection"),
        ("1; DROP TABLE users--", "Stacked query injection"),
        ("' AND 1=1--", "Boolean-based blind"),
        ("' AND SLEEP(5)--", "Time-based blind"),
        ("admin'--", "Authentication bypass"),
        ("1' ORDER BY 1--", "Column enumeration"),
        ("' OR 1=1 LIMIT 1--", "LIMIT injection"),
        ("'; EXEC xp_cmdshell('whoami')--", "Command execution via SQLi"),
    ]
}

/// XSS test payloads.
pub fn xss_payloads() -> Vec<(&'static str, &'static str)> {
    vec![
        ("<script>alert('XSS')</script>", "Basic reflected XSS"),
        ("<img src=x onerror=alert('XSS')>", "IMG tag XSS"),
        ("<svg/onload=alert('XSS')>", "SVG XSS"),
        ("javascript:alert('XSS')", "JavaScript protocol"),
        ("<body onload=alert('XSS')>", "Body onload XSS"),
        ("';alert('XSS');//", "String break XSS"),
        ("<iframe src='javascript:alert(1)'>", "IFrame XSS"),
        ("\"><script>alert('XSS')</script>", "Attribute break XSS"),
    ]
}

/// Security headers to check.
pub fn check_security_headers(headers: &[(&str, &str)]) -> Vec<OwaspFinding> {
    let mut findings = Vec::new();
    let header_names: Vec<String> = headers.iter().map(|(n, _)| n.to_lowercase()).collect();

    let required = vec![
        ("content-security-policy", "CSP header", "Add Content-Security-Policy header", Severity::Medium),
        ("x-content-type-options", "X-Content-Type-Options", "Add X-Content-Type-Options: nosniff", Severity::Low),
        ("x-frame-options", "X-Frame-Options", "Add X-Frame-Options: DENY or SAMEORIGIN", Severity::Medium),
        ("strict-transport-security", "HSTS", "Add Strict-Transport-Security header", Severity::High),
        ("x-xss-protection", "X-XSS-Protection", "Add X-XSS-Protection: 1; mode=block", Severity::Low),
    ];

    for (header, name, fix, severity) in required {
        if !header_names.contains(&header.to_string()) {
            findings.push(OwaspFinding {
                category: OwaspCategory::SecurityMisconfiguration,
                title: format!("Missing {name} header"),
                description: format!("The {name} security header is not set"),
                severity,
                url: String::new(),
                evidence: format!("Header '{header}' not found in response"),
                remediation: fix.into(),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sqli_payloads() {
        assert!(sqli_payloads().len() >= 8);
    }

    #[test]
    fn test_xss_payloads() {
        assert!(xss_payloads().len() >= 6);
    }

    #[test]
    fn test_missing_headers() {
        let headers: Vec<(&str, &str)> = vec![("Server", "nginx")];
        let findings = check_security_headers(&headers);
        assert!(findings.len() >= 4);
    }

    #[test]
    fn test_all_headers_present() {
        let headers = vec![
            ("content-security-policy", "default-src 'self'"),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("strict-transport-security", "max-age=31536000"),
            ("x-xss-protection", "1; mode=block"),
        ];
        let findings = check_security_headers(&headers);
        assert!(findings.is_empty());
    }
}
