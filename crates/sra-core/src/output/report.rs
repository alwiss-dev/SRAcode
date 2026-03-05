//! Structured analysis report.
//!
//! `AnalysisReport` is the top-level artefact produced by a full SRA run.
//! It is serialisable to JSON and YAML so it can be consumed by:
//! - the CLI pretty-printer
//! - the Python AI layer (`ai/agent.py`)
//! - future web dashboard

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::engine::lateral_movement::LateralMovementReport;
use crate::engine::path_finder::AttackPath;
use crate::engine::propagation::PropagationResult;
use crate::scoring::SecurityResilienceScore;

// ---------------------------------------------------------------------------
// AttackPathSummary — JSON-friendly wrapper for AttackPath
// ---------------------------------------------------------------------------

/// A compact, serialisable summary of a single attack path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPathSummary {
    pub nodes: Vec<String>,
    pub path_probability: f64,
    pub hop_count: usize,
}

impl From<&AttackPath> for AttackPathSummary {
    fn from(p: &AttackPath) -> Self {
        Self {
            hop_count: p.hop_count(),
            nodes: p.nodes.clone(),
            path_probability: p.path_probability,
        }
    }
}

// ---------------------------------------------------------------------------
// AnalysisReport
// ---------------------------------------------------------------------------

/// The complete output of one SRA analysis run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    /// ISO-8601 timestamp of when the report was generated.
    pub generated_at: String,

    /// Topology-level metadata forwarded from the input file.
    pub topology_metadata: HashMap<String, serde_json::Value>,

    /// Node-level compromise probabilities after propagation.
    pub propagation: PropagationResult,

    /// Security Resilience Score with sub-scores.
    pub score: SecurityResilienceScore,

    /// Lateral movement pivot analysis.
    pub lateral_movement: LateralMovementReport,

    /// All attack paths found, keyed by `"<source>→<target>"`.
    pub attack_paths: HashMap<String, Vec<AttackPathSummary>>,

    /// Entry node ids that were specified for this run.
    pub entry_nodes: Vec<String>,
}

impl AnalysisReport {
    /// Serialise this report to a pretty-printed JSON string.
    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("Failed to serialise report to JSON")
    }

    /// Serialise this report to a compact JSON string.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).context("Failed to serialise report to JSON")
    }

    /// Serialise this report to YAML.
    pub fn to_yaml(&self) -> Result<String> {
        serde_yaml::to_string(self).context("Failed to serialise report to YAML")
    }

    /// Deserialise a report from a JSON string.
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json).context("Failed to parse report JSON")
    }

    /// Print a human-readable summary to stdout.
    pub fn print_summary(&self) {
        println!("╔══════════════════════════════════════════════════════════════════╗");
        println!("║          SECURITY RESILIENCE ANALYZER — REPORT SUMMARY          ║");
        println!("╚══════════════════════════════════════════════════════════════════╝");
        println!();
        println!("  Generated : {}", self.generated_at);
        println!("  Entry nodes: {}", self.entry_nodes.join(", "));
        println!();
        println!("┌─ SECURITY RESILIENCE SCORE ──────────────────────────────────────┐");
        println!("│  Overall score        : {:.1} / 100", self.score.overall);
        println!("│  Risk tier            : {}", self.score.risk_tier);
        println!(
            "│  Attack surface       : {:.1}% of nodes exposed",
            self.score.attack_surface_score
        );
        println!(
            "│  Critical asset exp.  : {:.1}%",
            self.score.critical_asset_exposure
        );
        println!(
            "│  Lateral movement     : {:.1}% avg pivot score",
            self.score.lateral_movement_score
        );
        println!("└──────────────────────────────────────────────────────────────────┘");
        println!();

        println!("┌─ NODE RISK PROFILE (top 10 by compromise probability) ───────────┐");
        for risk in self.propagation.node_risks.iter().take(10) {
            let bar_len = (risk.compromise_prob * 20.0) as usize;
            let bar = "█".repeat(bar_len) + &"░".repeat(20 - bar_len);
            println!(
                "│  [{bar}]  {:>5.1}%  {}  ({})",
                risk.compromise_prob * 100.0,
                risk.node_id,
                risk.node_name,
            );
        }
        println!("└──────────────────────────────────────────────────────────────────┘");
        println!();

        if !self.lateral_movement.pivots.is_empty() {
            println!("┌─ TOP PIVOT NODES (lateral movement) ─────────────────────────────┐");
            for pivot in self.lateral_movement.pivots.iter().take(5) {
                println!(
                    "│  {} ({}) — blast radius: {}  pivot score: {:.2}",
                    pivot.node_id,
                    pivot.node_name,
                    pivot.blast_radius,
                    pivot.pivot_score
                );
            }
            println!("└──────────────────────────────────────────────────────────────────┘");
            println!();
        }

        if !self.attack_paths.is_empty() {
            println!("┌─ ATTACK PATHS ───────────────────────────────────────────────────┐");
            for (key, paths) in &self.attack_paths {
                println!("│  {} ({} path(s))", key, paths.len());
                for (i, p) in paths.iter().enumerate().take(3) {
                    println!(
                        "│    [{i}] {} hops  p={:.3}  {}",
                        p.hop_count,
                        p.path_probability,
                        p.nodes.join(" → ")
                    );
                }
            }
            println!("└──────────────────────────────────────────────────────────────────┘");
            println!();
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::path_finder::AttackPath;

    #[test]
    fn attack_path_summary_conversion() {
        let p = AttackPath {
            nodes: vec!["a".to_string(), "b".to_string(), "c".to_string()],
            path_probability: 0.48,
        };
        let s = AttackPathSummary::from(&p);
        assert_eq!(s.hop_count, 2);
        assert!((s.path_probability - 0.48).abs() < 1e-9);
    }
}
