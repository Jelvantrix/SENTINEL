//! Technology stack detection from HTTP headers, HTML content, and response patterns.

use serde::{Deserialize, Serialize};

/// Detected technology.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedTech {
    /// Technology name.
    pub name: String,
    /// Category.
    pub category: TechCategory,
    /// Version if detectable.
    pub version: Option<String>,
    /// Confidence (0-1).
    pub confidence: f64,
    /// Detection evidence.
    pub evidence: String,
}

/// Technology categories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TechCategory {
    /// Web server.
    WebServer,
    /// Programming language/framework.
    Framework,
    /// CMS.
    Cms,
    /// JavaScript framework.
    JsFramework,
    /// CDN.
    Cdn,
    /// WAF.
    Waf,
    /// Operating system.
    Os,
    /// Database.
    Database,
    /// Analytics.
    Analytics,
}

/// Detect technologies from HTTP headers.
pub fn detect_from_headers(headers: &[(&str, &str)]) -> Vec<DetectedTech> {
    let mut techs = Vec::new();
    for &(name, value) in headers {
        let name_lower = name.to_lowercase();
        let value_lower = value.to_lowercase();

        if name_lower == "server" {
            if value_lower.contains("nginx") { techs.push(DetectedTech { name: "Nginx".into(), category: TechCategory::WebServer, version: extract_version(value), confidence: 0.95, evidence: format!("Server: {value}") }); }
            if value_lower.contains("apache") { techs.push(DetectedTech { name: "Apache".into(), category: TechCategory::WebServer, version: extract_version(value), confidence: 0.95, evidence: format!("Server: {value}") }); }
            if value_lower.contains("iis") { techs.push(DetectedTech { name: "IIS".into(), category: TechCategory::WebServer, version: extract_version(value), confidence: 0.95, evidence: format!("Server: {value}") }); }
        }
        if name_lower == "x-powered-by" {
            if value_lower.contains("php") { techs.push(DetectedTech { name: "PHP".into(), category: TechCategory::Framework, version: extract_version(value), confidence: 0.9, evidence: format!("X-Powered-By: {value}") }); }
            if value_lower.contains("express") { techs.push(DetectedTech { name: "Express.js".into(), category: TechCategory::Framework, version: None, confidence: 0.9, evidence: format!("X-Powered-By: {value}") }); }
            if value_lower.contains("asp.net") { techs.push(DetectedTech { name: "ASP.NET".into(), category: TechCategory::Framework, version: None, confidence: 0.9, evidence: format!("X-Powered-By: {value}") }); }
        }
        // WAF detection
        if name_lower == "x-sucuri-id" || name_lower == "x-sucuri-cache" { techs.push(DetectedTech { name: "Sucuri WAF".into(), category: TechCategory::Waf, version: None, confidence: 0.95, evidence: format!("{name}: {value}") }); }
        if name_lower == "cf-ray" { techs.push(DetectedTech { name: "Cloudflare".into(), category: TechCategory::Cdn, version: None, confidence: 0.95, evidence: format!("{name}: {value}") }); }
    }
    techs
}

/// Detect technologies from HTML content.
pub fn detect_from_html(html: &str) -> Vec<DetectedTech> {
    let mut techs = Vec::new();
    let lower = html.to_lowercase();

    if lower.contains("wp-content") || lower.contains("wp-includes") {
        techs.push(DetectedTech { name: "WordPress".into(), category: TechCategory::Cms, version: None, confidence: 0.9, evidence: "wp-content/wp-includes paths".into() });
    }
    if lower.contains("joomla") { techs.push(DetectedTech { name: "Joomla".into(), category: TechCategory::Cms, version: None, confidence: 0.8, evidence: "Joomla reference".into() }); }
    if lower.contains("drupal") { techs.push(DetectedTech { name: "Drupal".into(), category: TechCategory::Cms, version: None, confidence: 0.8, evidence: "Drupal reference".into() }); }
    if lower.contains("react") || lower.contains("__next") { techs.push(DetectedTech { name: "React".into(), category: TechCategory::JsFramework, version: None, confidence: 0.7, evidence: "React/Next.js markers".into() }); }
    if lower.contains("vue") || lower.contains("__nuxt") { techs.push(DetectedTech { name: "Vue.js".into(), category: TechCategory::JsFramework, version: None, confidence: 0.7, evidence: "Vue/Nuxt markers".into() }); }
    if lower.contains("angular") { techs.push(DetectedTech { name: "Angular".into(), category: TechCategory::JsFramework, version: None, confidence: 0.7, evidence: "Angular reference".into() }); }
    if lower.contains("google-analytics") || lower.contains("gtag") { techs.push(DetectedTech { name: "Google Analytics".into(), category: TechCategory::Analytics, version: None, confidence: 0.9, evidence: "GA tracking code".into() }); }

    techs
}

fn extract_version(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.split('/').collect();
    if parts.len() >= 2 {
        let ver = parts[1].trim().split_whitespace().next().unwrap_or("");
        if !ver.is_empty() { return Some(ver.to_string()); }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_detection() {
        let headers = vec![("Server", "nginx/1.25.3"), ("X-Powered-By", "PHP/8.2")];
        let techs = detect_from_headers(&headers);
        assert!(techs.iter().any(|t| t.name == "Nginx"));
        assert!(techs.iter().any(|t| t.name == "PHP"));
    }

    #[test]
    fn test_html_detection() {
        let html = "<html><head><link rel='stylesheet' href='/wp-content/themes/test/style.css'></head></html>";
        let techs = detect_from_html(html);
        assert!(techs.iter().any(|t| t.name == "WordPress"));
    }

    #[test]
    fn test_waf_detection() {
        let headers = vec![("cf-ray", "abc123-LAX")];
        let techs = detect_from_headers(&headers);
        assert!(techs.iter().any(|t| t.name == "Cloudflare"));
    }
}
