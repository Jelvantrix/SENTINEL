//! Pre-built security analytics queries.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeRange { pub start: DateTime<Utc>, pub end: DateTime<Utc> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopTalker { pub process: String, pub bytes_total: u64, pub connection_count: u64 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconingCandidate { pub dst_ip: String, pub interval_mean: f64, pub regularity: f64, pub connection_count: u64 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewExecutable { pub path: String, pub hash: String, pub first_seen: DateTime<Utc> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegeEscalation { pub user: String, pub from_priv: String, pub to_priv: String, pub timestamp: DateTime<Utc> }

/// Pre-built analytical query definitions.
pub struct AnalyticalQueries;

impl AnalyticalQueries {
    /// SQL for top network talkers.
    pub fn top_talkers_sql(limit: usize) -> String {
        format!("SELECT process_name, SUM(bytes_sent + bytes_recv) as total_bytes, COUNT(*) as conn_count FROM network_flows GROUP BY process_name ORDER BY total_bytes DESC LIMIT {}", limit)
    }

    /// SQL for beaconing detection.
    pub fn beaconing_candidates_sql(regularity_threshold: f64) -> String {
        format!("SELECT dst_ip, AVG(interval_seconds) as mean_interval, STDDEV(interval_seconds)/AVG(interval_seconds) as cv, COUNT(*) as conn_count FROM connection_intervals GROUP BY dst_ip HAVING cv < {} AND conn_count > 20 ORDER BY cv ASC", regularity_threshold)
    }

    /// SQL for new executables since baseline date.
    pub fn new_executables_sql() -> &'static str {
        "SELECT file_path, sha256, MIN(timestamp) as first_seen FROM process_events WHERE first_seen > ? GROUP BY file_path, sha256 ORDER BY first_seen DESC"
    }

    /// SQL for entropy outliers.
    pub fn entropy_outliers_sql(threshold: f64) -> String {
        format!("SELECT file_path, entropy, file_size FROM file_events WHERE entropy > {} ORDER BY entropy DESC", threshold)
    }

    /// SQL for DNS tunneling candidates.
    pub fn dns_tunneling_sql() -> &'static str {
        "SELECT base_domain, COUNT(DISTINCT subdomain) as unique_subs, AVG(LENGTH(subdomain)) as avg_sub_len, COUNT(*) as query_count FROM dns_queries GROUP BY base_domain HAVING unique_subs > 50 AND avg_sub_len > 20 ORDER BY unique_subs DESC"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_generation() {
        let sql = AnalyticalQueries::top_talkers_sql(10);
        assert!(sql.contains("LIMIT 10"));
        let sql = AnalyticalQueries::beaconing_candidates_sql(0.3);
        assert!(sql.contains("0.3"));
    }
}
