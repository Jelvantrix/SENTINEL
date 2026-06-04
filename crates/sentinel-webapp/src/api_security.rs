//! API security testing — REST, GraphQL, gRPC vulnerability assessment.

use serde::{Deserialize, Serialize};

/// API security finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiSecurityFinding {
    /// API type.
    pub api_type: ApiType,
    /// Finding.
    pub finding: String,
    /// Severity.
    pub severity: u8,
    /// Endpoint.
    pub endpoint: String,
}

/// API types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ApiType { Rest, GraphQl, Grpc }

/// REST API security checks.
pub fn rest_security_checks() -> Vec<(&'static str, &'static str, u8)> {
    vec![
        ("No authentication", "API endpoints accessible without credentials", 9),
        ("Broken object level auth", "Can access other users' objects by changing ID", 9),
        ("Mass assignment", "API accepts unexpected fields that modify internal state", 8),
        ("No rate limiting", "API has no rate limiting — brute force possible", 7),
        ("Excessive data exposure", "API returns more data than needed", 6),
        ("No input validation", "API accepts malformed input without validation", 7),
        ("Improper error handling", "API returns stack traces or internal details", 5),
        ("No HTTPS", "API accessible over plain HTTP", 8),
        ("CORS wildcard", "CORS allows all origins (Access-Control-Allow-Origin: *)", 6),
        ("No pagination", "API returns unbounded results — DoS risk", 5),
    ]
}

/// GraphQL-specific vulnerabilities.
pub fn graphql_attacks() -> Vec<(&'static str, &'static str, u8)> {
    vec![
        ("Introspection enabled", "Full schema exposed via introspection query", 6),
        ("Query depth attack", "Deeply nested queries cause DoS", 7),
        ("Batch query attack", "Multiple queries in single request", 6),
        ("Field suggestion", "Error messages suggest valid field names", 4),
        ("SQL injection in resolvers", "GraphQL resolvers pass unsanitized input to SQL", 9),
        ("Authorization bypass", "Different query paths bypass auth checks", 9),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rest_checks() {
        assert!(rest_security_checks().len() >= 8);
    }

    #[test]
    fn test_graphql_attacks() {
        assert!(graphql_attacks().len() >= 5);
    }
}
