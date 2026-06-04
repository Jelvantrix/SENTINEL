use crate::vault::compute_sha256;

/// Verify data integrity by comparing SHA-256 hashes
pub fn verify_hash(data: &[u8], expected_hash: &str) -> bool {
    let actual = compute_sha256(data);
    actual == expected_hash
}

/// Detect tampering by comparing stored vs recomputed hashes
pub struct IntegrityChecker;

impl IntegrityChecker {
    pub fn check(data: &[u8], stored_hash: &str) -> IntegrityResult {
        let computed = compute_sha256(data);
        if computed == stored_hash {
            IntegrityResult::Valid
        } else {
            IntegrityResult::Tampered {
                expected: stored_hash.to_string(),
                actual: computed,
            }
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum IntegrityResult {
    Valid,
    Tampered { expected: String, actual: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_integrity_valid() {
        let data = b"test data";
        let hash = compute_sha256(data);
        assert_eq!(IntegrityChecker::check(data, &hash), IntegrityResult::Valid);
    }

    #[test]
    fn test_integrity_tampered() {
        let result = IntegrityChecker::check(b"modified data", "original_hash");
        assert!(matches!(result, IntegrityResult::Tampered { .. }));
    }
}
