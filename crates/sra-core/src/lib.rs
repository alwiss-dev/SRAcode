//! sra-core: Security Resilience Analyzer — core library.
//!
//! This crate exposes the attack-graph model, deterministic risk propagation
//! engine, resilience scoring, and structured reporting primitives.
//!
//! # Module layout
//! ```text
//! sra_core
//! ├── graph      — topology model (nodes, edges, builder)
//! ├── engine     — path-finding, risk propagation, lateral movement
//! ├── scoring    — Security Resilience Score calculation
//! └── output     — structured analysis reports (JSON / YAML)
//! ```

pub mod engine;
pub mod graph;
pub mod output;
pub mod scoring;

// Re-export the most commonly used public surface.
pub use graph::builder::TopologyGraph;
pub use graph::edge::{EdgeData, EdgeType};
pub use graph::node::{NodeData, NodeType};
pub use output::AnalysisReport;
pub use scoring::resilience::RiskTier;
pub use scoring::SecurityResilienceScore;
