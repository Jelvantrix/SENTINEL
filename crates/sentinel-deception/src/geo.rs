//! Geolocation engine — maps IP addresses to geographic locations using local databases.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Geolocation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoResult {
    /// IP address queried.
    pub ip: String,
    /// Country code (ISO 3166-1 alpha-2).
    pub country_code: String,
    /// Country name.
    pub country: String,
    /// Region/State.
    pub region: Option<String>,
    /// City.
    pub city: Option<String>,
    /// Latitude.
    pub latitude: f64,
    /// Longitude.
    pub longitude: f64,
    /// Is this a known VPN/proxy provider.
    pub is_anonymous_proxy: bool,
    /// Is this a known hosting/datacenter IP.
    pub is_datacenter: bool,
    /// Is this a Tor exit node.
    pub is_tor_exit: bool,
}

/// Local geolocation database.
pub struct GeoDatabase {
    /// Known threat-source countries (for heightened alerts).
    threat_countries: Vec<String>,
    /// Known VPN/proxy CIDR ranges.
    known_proxies: Vec<String>,
    /// Known Tor exit node IPs.
    tor_exits: Vec<String>,
    /// Country code to name mapping.
    country_names: HashMap<String, String>,
}

impl GeoDatabase {
    /// Create a new geo database with built-in data.
    pub fn new() -> Self {
        let mut country_names = HashMap::new();
        let countries = [
            ("US", "United States"), ("CN", "China"), ("RU", "Russia"),
            ("DE", "Germany"), ("FR", "France"), ("GB", "United Kingdom"),
            ("JP", "Japan"), ("KR", "South Korea"), ("BR", "Brazil"),
            ("IN", "India"), ("AU", "Australia"), ("CA", "Canada"),
            ("NL", "Netherlands"), ("SE", "Sweden"), ("NO", "Norway"),
            ("RO", "Romania"), ("UA", "Ukraine"), ("IR", "Iran"),
            ("KP", "North Korea"), ("VN", "Vietnam"), ("TH", "Thailand"),
            ("NG", "Nigeria"), ("PK", "Pakistan"), ("IL", "Israel"),
        ];
        for (code, name) in countries {
            country_names.insert(code.to_string(), name.to_string());
        }

        Self {
            threat_countries: vec!["CN".to_string(), "RU".to_string(), "KP".to_string(), "IR".to_string()],
            known_proxies: vec!["104.16.0.0/12".to_string(), "162.158.0.0/15".to_string()],
            tor_exits: Vec::new(),
            country_names,
        }
    }

    /// Check if a country is on the heightened threat list.
    pub fn is_threat_country(&self, country_code: &str) -> bool {
        self.threat_countries.contains(&country_code.to_uppercase())
    }

    /// Get country name from code.
    pub fn country_name(&self, code: &str) -> String {
        self.country_names.get(&code.to_uppercase())
            .cloned()
            .unwrap_or_else(|| code.to_string())
    }

    /// Add a Tor exit node.
    pub fn add_tor_exit(&mut self, ip: &str) {
        self.tor_exits.push(ip.to_string());
    }

    /// Check if an IP is a known Tor exit.
    pub fn is_tor_exit(&self, ip: &str) -> bool {
        self.tor_exits.contains(&ip.to_string())
    }

    /// Get threat country list.
    pub fn threat_countries(&self) -> &[String] {
        &self.threat_countries
    }
}

impl Default for GeoDatabase {
    fn default() -> Self { Self::new() }
}

/// Estimate attacker timezone from activity timestamps.
pub fn estimate_timezone(activity_hours_utc: &[u8]) -> Option<i8> {
    if activity_hours_utc.is_empty() { return None; }

    // Find the peak activity hour
    let mut hour_counts = [0u32; 24];
    for &hour in activity_hours_utc {
        if (hour as usize) < 24 {
            hour_counts[hour as usize] += 1;
        }
    }

    let peak_hour = hour_counts.iter().enumerate()
        .max_by_key(|(_, &count)| count)
        .map(|(hour, _)| hour as u8)?;

    // Assume peak activity is around 10-14 local time (business hours)
    let estimated_local_peak = 12u8;
    let offset = (estimated_local_peak as i16 - peak_hour as i16) as i8;
    Some(if offset > 12 { offset - 24 } else if offset < -12 { offset + 24 } else { offset })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threat_country() {
        let db = GeoDatabase::new();
        assert!(db.is_threat_country("CN"));
        assert!(db.is_threat_country("RU"));
        assert!(!db.is_threat_country("US"));
    }

    #[test]
    fn test_country_name() {
        let db = GeoDatabase::new();
        assert_eq!(db.country_name("US"), "United States");
        assert_eq!(db.country_name("JP"), "Japan");
    }

    #[test]
    fn test_tor_exit() {
        let mut db = GeoDatabase::new();
        db.add_tor_exit("1.2.3.4");
        assert!(db.is_tor_exit("1.2.3.4"));
        assert!(!db.is_tor_exit("5.6.7.8"));
    }

    #[test]
    fn test_timezone_estimation() {
        // Activity peaks at UTC 14:00 → local peak 12:00 → offset -2
        let hours: Vec<u8> = vec![13, 14, 14, 14, 15, 14, 13, 14, 15, 14];
        let tz = estimate_timezone(&hours);
        assert!(tz.is_some());
    }
}
