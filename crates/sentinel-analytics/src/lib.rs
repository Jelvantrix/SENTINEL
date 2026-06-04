//! Analytical backend — DuckDB-backed query engine, Parquet storage, time series analysis.

pub mod duckdb_backend;
pub mod parquet_store;
pub mod analytical_queries;
pub mod time_series;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum AnalyticsError {
    #[error("Query error: {0}")] Query(String),
    #[error("IO error: {0}")] Io(#[from] std::io::Error),
    #[error("Storage error: {0}")] Storage(String),
}

pub type Result<T> = std::result::Result<T, AnalyticsError>;
