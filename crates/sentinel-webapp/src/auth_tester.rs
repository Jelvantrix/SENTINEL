//! Authentication and session management testing.

use serde::{Deserialize, Serialize};

/// Authentication test result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthTestResult {
    /// Test name.
    pub test_name: String,
    /// Passed.
    pub passed: bool,
    /// Details.
    pub details: String,
    /// Severity if failed.
    pub severity: u8,
}

/// Common default credentials to test.
pub fn default_credentials() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        ("admin", "admin", "Generic admin"),
        ("admin", "password", "Generic admin"),
        ("admin", "123456", "Weak password"),
        ("root", "root", "Root default"),
        ("root", "toor", "Root reversed"),
        ("administrator", "administrator", "Windows default"),
        ("user", "user", "Generic user"),
        ("test", "test", "Test account"),
        ("guest", "guest", "Guest account"),
        ("admin", "admin123", "Common weak password"),
        ("postgres", "postgres", "PostgreSQL default"),
        ("mysql", "mysql", "MySQL default"),
        ("tomcat", "tomcat", "Tomcat default"),
        ("jenkins", "jenkins", "Jenkins default"),
    ]
}

/// JWT common weaknesses to test.
pub fn jwt_weaknesses() -> Vec<(&'static str, &'static str)> {
    vec![
        ("alg:none", "Algorithm set to 'none' — signature bypass"),
        ("alg:HS256→RS256", "Algorithm confusion — HMAC with RSA public key"),
        ("weak_secret", "Brute-forceable HMAC secret"),
        ("no_expiry", "Token has no expiration (exp claim)"),
        ("kid_injection", "Key ID (kid) parameter injection"),
        ("jwk_injection", "JWK header injection — supply own key"),
        ("jku_injection", "JKU URL manipulation — point to attacker's key server"),
    ]
}

/// Session management checks.
pub fn session_checks() -> Vec<(&'static str, &'static str, u8)> {
    vec![
        ("Session fixation", "Session ID should change after login", 8),
        ("Session in URL", "Session ID should not appear in URL", 7),
        ("Secure flag", "Session cookie must have Secure flag", 6),
        ("HttpOnly flag", "Session cookie must have HttpOnly flag", 6),
        ("SameSite", "Session cookie should have SameSite attribute", 5),
        ("Session timeout", "Sessions should expire after inactivity", 5),
        ("Concurrent sessions", "Limit simultaneous sessions per user", 4),
        ("Logout invalidation", "Session must be invalidated on logout", 7),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_creds() {
        let creds = default_credentials();
        assert!(creds.len() >= 10);
    }

    #[test]
    fn test_jwt_weaknesses() {
        assert!(jwt_weaknesses().len() >= 5);
    }

    #[test]
    fn test_session_checks() {
        assert!(session_checks().len() >= 6);
    }
}
