//! Shared utilities for CLI commands.

use std::path::Path;

use anyhow::{Context, Result};
use clap::ValueEnum;
use sra_core::graph::builder::TopologyGraph;

// ---------------------------------------------------------------------------
// OutputFormat
// ---------------------------------------------------------------------------

/// Supported serialisation formats for CLI output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Pretty-printed human-readable summary (default).
    Pretty,
    /// JSON output.
    Json,
    /// YAML output.
    Yaml,
    /// Mermaid flowchart diagram (raw diagram only).
    Mermaid,
    /// Full Markdown report with tables and embedded Mermaid graph.
    Markdown,
}

// ---------------------------------------------------------------------------
// Format auto-detection
// ---------------------------------------------------------------------------

/// Infer the output format from the destination file extension.
///
/// Only overrides the format when the caller has not explicitly chosen one
/// (i.e. the format is still the default `Pretty`).
pub fn infer_format_from_path(path: &Path, explicit: OutputFormat) -> OutputFormat {
    if explicit != OutputFormat::Pretty {
        return explicit;
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "md" => OutputFormat::Markdown,
        "json" => OutputFormat::Json,
        "yaml" | "yml" => OutputFormat::Yaml,
        _ => OutputFormat::Pretty,
    }
}

// ---------------------------------------------------------------------------
// Topology loader
// ---------------------------------------------------------------------------

/// Read and parse a topology file.  Detects JSON vs YAML by file extension.
/// Returns the constructed graph and the raw file text.
pub fn load_topology(path: &Path) -> Result<(TopologyGraph, String)> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("Cannot read topology file: {}", path.display()))?;

    let graph = match ext.as_str() {
        "yaml" | "yml" => TopologyGraph::from_yaml(&contents)
            .with_context(|| format!("Failed to parse YAML topology: {}", path.display()))?,
        "json" | _ => TopologyGraph::from_json(&contents)
            .with_context(|| format!("Failed to parse JSON topology: {}", path.display()))?,
    };

    Ok((graph, contents))
}
