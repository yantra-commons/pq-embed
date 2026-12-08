//! pq-embed core library.
//!
//! Analyses firmware projects and signed images to answer whether secure boot can move to
//! post-quantum signatures. This crate performs no cryptography and has no CLI or MCP
//! dependencies.

pub mod data;
pub mod detect;
pub mod fit;
pub mod ingest;
pub mod model;
pub mod report;

/// Schema version string emitted in every tool output.
pub const OUTPUT_SCHEMA_VERSION: &str = "1";
