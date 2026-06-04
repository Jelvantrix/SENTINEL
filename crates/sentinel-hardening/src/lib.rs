//! Security hardening intelligence — CIS benchmarks, NIST 800-53, STIG,
//! configuration drift tracking, attack surface quantification, vulnerability tracking.

pub mod cis_benchmarks;
pub mod nist_800_53;
pub mod stig;
pub mod drift_tracker;
pub mod attack_surface;
pub mod vuln_versions;
pub mod least_privilege;
pub mod policy_validator;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum HardeningError {
    #[error("Check error: {0}")] Check(String),
    #[error("IO error: {0}")] Io(#[from] std::io::Error),
    #[error("Parse error: {0}")] Parse(String),
}

pub type Result<T> = std::result::Result<T, HardeningError>;
