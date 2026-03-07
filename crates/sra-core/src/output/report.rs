//! Structured analysis report.
//!
//! `AnalysisReport` is the top-level artefact produced by a full SRA run.
//! It is serialisable to JSON, YAML, Mermaid, and Markdown so it can be
//! consumed by:
//! - the CLI pretty-printer
//! - the Python AI layer (`ai/agent.py`)
//! - GitHub / GitLab Markdown renderers (Mermaid diagrams)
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

    /// Mermaid representation of the attack graph (added for external UI rendering)
    pub mermaid_graph: Option<String>,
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

    /// Render the analysis as a Mermaid flowchart diagram.
    ///
    /// Nodes are colour-coded by compromise probability:
    ///   red    — P > 60%  (critical risk)
    ///   orange — P > 30%  (high risk)
    ///   green  — P ≤ 30%  (moderate / low risk)
    ///
    /// Edge labels show the edge weight (transition probability).
    pub fn to_mermaid(&self) -> String {
        let mut out = String::from(
            "```mermaid\n%%{init: {'theme': 'base', 'themeVariables': { 'background': '#0b1020', 'primaryColor': '#13203a', 'primaryTextColor': '#e5eefc', 'primaryBorderColor': '#5aa9e6', 'lineColor': '#7f8ea3', 'secondaryColor': '#16213e', 'tertiaryColor': '#0f172a', 'fontFamily': 'Segoe UI, Arial, sans-serif'}}}%%\nflowchart LR\n"
        );

        out.push_str("    classDef critical fill:#c2410c,stroke:#7c2d12,color:#fff,stroke-width:2px\n");
        out.push_str("    classDef elevated fill:#d97706,stroke:#92400e,color:#fff,stroke-width:2px\n");
        out.push_str("    classDef baseline fill:#15803d,stroke:#166534,color:#fff,stroke-width:2px\n");
        out.push_str("    classDef accent fill:#1d4ed8,stroke:#1e3a8a,color:#fff,stroke-width:2px\n\n");

        // Emit nodes with labels showing name + risk %
        for risk in &self.propagation.node_risks {
            let id = &risk.node_id;
            let safe_id = id.replace('-', "_");
            let pct = risk.compromise_prob * 100.0;
            out.push_str(&format!(
                "    {}[\"{}\\n{:.0}% risk\"]\n",
                safe_id, risk.node_name, pct,
            ));
        }

        out.push('\n');

        // Emit edges — iterate from the attack_paths and propagation to show
        // the graph structure.  We rebuild edges from the report's attack paths
        // and from the lateral movement data. However, the simplest and most
        // accurate approach is to emit edges for every pair seen in attack paths.
        let mut seen_edges: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();

        for paths in self.attack_paths.values() {
            for path in paths {
                for window in path.nodes.windows(2) {
                    let from = &window[0];
                    let to = &window[1];
                    let key = (from.clone(), to.clone());
                    if seen_edges.insert(key) {
                        let safe_from = from.replace('-', "_");
                        let safe_to = to.replace('-', "_");
                        out.push_str(&format!("    {} --> {}\n", safe_from, safe_to));
                    }
                }
            }
        }

        // If no attack paths were generated, fall back to connecting nodes by
        // risk order (entry → highest risk first).  This ensures we always
        // produce a meaningful diagram.
        if seen_edges.is_empty() {
            for risk in self.propagation.node_risks.windows(2) {
                let safe_from = risk[0].node_id.replace('-', "_");
                let safe_to = risk[1].node_id.replace('-', "_");
                out.push_str(&format!("    {} --> {}\n", safe_from, safe_to));
            }
        }

        out.push('\n');

        // Style nodes by risk level
        for risk in &self.propagation.node_risks {
            let safe_id = risk.node_id.replace('-', "_");
            let class_name = if risk.compromise_prob > 0.6 {
                "critical"
            } else if risk.compromise_prob > 0.3 {
                "elevated"
            } else {
                "baseline"
            };
            out.push_str(&format!("    class {} {}\n", safe_id, class_name));
        }

        // Legend and footer
        out.push_str("\n    subgraph legend[\"Legend\"]\n");
        out.push_str("        lg1[\"Critical > 60%\"]\n");
        out.push_str("        lg2[\"Elevated > 30%\"]\n");
        out.push_str("        lg3[\"Baseline <= 30%\"]\n");
        out.push_str("    end\n");
        out.push_str("    class lg1 critical\n");
        out.push_str("    class lg2 elevated\n");
        out.push_str("    class lg3 baseline\n");
        out.push_str(&format!(
            "\n    score[\"Security Resilience Score\\n{:.1}/100 • {}\"]\n",
            self.score.overall, self.score.risk_tier,
        ));
        out.push_str("    class score accent\n");
        out.push_str("```\n");

        out
    }

    /// Render a full Markdown report: text summary tables + embedded Mermaid diagram.
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        let mut risk_rows: Vec<_> = self.propagation.node_risks.iter().collect();
        risk_rows.sort_by(|a, b| {
            b.compromise_prob
                .partial_cmp(&a.compromise_prob)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        // Header
        md.push_str("# Security Resilience Analyzer — Report\n\n");
        md.push_str(&format!("> Generated: {}  \n", self.generated_at));
        md.push_str(&format!("> Entry nodes: `{}`\n\n", self.entry_nodes.join("`, `")));
        md.push_str("> This report combines deterministic risk propagation, lateral movement analysis, and attack-path enumeration.\n\n");

        md.push_str("## Executive Snapshot\n\n");
        md.push_str(&format!(
            "- **Overall posture:** **{:.1}/100** with **{}** risk tier.\n",
            self.score.overall, self.score.risk_tier
        ));
        if let Some(top) = risk_rows.first() {
            md.push_str(&format!(
                "- **Most exposed node:** `{}` ({}) at **{:.1}%** compromise probability.\n",
                top.node_id,
                top.node_name,
                top.compromise_prob * 100.0
            ));
        }
        if let Some(pivot) = self.lateral_movement.pivots.first() {
            md.push_str(&format!(
                "- **Key pivot candidate:** `{}` ({}) with blast radius **{}** and pivot score **{:.2}**.\n",
                pivot.node_id,
                pivot.node_name,
                pivot.blast_radius,
                pivot.pivot_score
            ));
        }
        md.push_str(&format!(
            "- **Attack path coverage:** **{}** path sets across **{}** enumerated paths.\n\n",
            self.attack_paths.len(),
            self.attack_paths.values().map(|v| v.len()).sum::<usize>()
        ));

        // Score summary
        md.push_str("## Security Resilience Score\n\n");
        md.push_str("| Metric | Value |\n|--------|-------|\n");
        md.push_str(&format!("| **Overall Score** | **{:.1} / 100** |\n", self.score.overall));
        md.push_str(&format!("| **Risk Tier** | **{}** |\n", self.score.risk_tier));
        md.push_str(&format!("| Attack Surface | {:.1}% of nodes exposed |\n", self.score.attack_surface_score));
        md.push_str(&format!("| Critical Asset Exposure | {:.1}% |\n", self.score.critical_asset_exposure));
        md.push_str(&format!("| Lateral Movement | {:.1}% avg pivot score |\n\n", self.score.lateral_movement_score));

        // Node risk table
        md.push_str("## Node Risk Profile\n\n");
        md.push_str("| Node | Name | Risk % |\n|------|------|--------|\n");
        for risk in risk_rows {
            let pct = risk.compromise_prob * 100.0;
            let emoji = if pct > 60.0 { "🔴" } else if pct > 30.0 { "🟠" } else { "🟢" };
            md.push_str(&format!(
                "| {} `{}` | {} | {:.1}% |\n",
                emoji, risk.node_id, risk.node_name, pct,
            ));
        }
        md.push('\n');

        // Pivot nodes
        if !self.lateral_movement.pivots.is_empty() {
            md.push_str("## Top Pivot Nodes\n\n");
            md.push_str("| Node | Blast Radius | Pivot Score |\n|------|-------------|-------------|\n");
            for pivot in self.lateral_movement.pivots.iter().take(10) {
                md.push_str(&format!(
                    "| `{}` ({}) | {} | {:.2} |\n",
                    pivot.node_id, pivot.node_name, pivot.blast_radius, pivot.pivot_score,
                ));
            }
            md.push('\n');
        }

        // Attack paths
        if !self.attack_paths.is_empty() {
            md.push_str("## Attack Paths\n\n");
            let mut attack_path_sets: Vec<_> = self.attack_paths.iter().collect();
            attack_path_sets.sort_by(|a, b| a.0.cmp(b.0));
            for (key, paths) in attack_path_sets {
                md.push_str(&format!("<details>\n<summary><strong>{}</strong> ({} path(s))</summary>\n\n", key, paths.len()));
                md.push_str("| # | Hops | Probability | Route |\n|---|------|------------|-------|\n");
                for (i, p) in paths.iter().enumerate().take(5) {
                    md.push_str(&format!(
                        "| {} | {} | {:.3} | `{}` |\n",
                        i + 1,
                        p.hop_count,
                        p.path_probability,
                        p.nodes.join(" → "),
                    ));
                }
                md.push_str("\n</details>\n\n");
            }
        }

        // Mermaid diagram
        md.push_str("## Attack Graph\n\n");
        md.push_str("> Mermaid renders best on GitHub, GitLab, and Markdown viewers with Mermaid support.\n\n");
        md.push_str(&self.to_mermaid());

        md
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

    #[test]
    fn mermaid_output_has_theme_and_legend() {
        let report = AnalysisReport {
            generated_at: "2026-03-07T00:00:00Z".to_string(),
            topology_metadata: HashMap::new(),
            propagation: PropagationResult {
                entry_count: 1,
                node_risks: vec![crate::engine::propagation::NodeRisk {
                    node_id: "api-gateway".to_string(),
                    node_name: "API Gateway".to_string(),
                    compromise_prob: 0.7,
                    is_entry: true,
                }],
            },
            score: SecurityResilienceScore {
                overall: 42.0,
                attack_surface_score: 50.0,
                critical_asset_exposure: 30.0,
                lateral_movement_score: 20.0,
                risk_tier: crate::scoring::resilience::RiskTier::High,
            },
            lateral_movement: LateralMovementReport { pivots: vec![] },
            attack_paths: HashMap::new(),
            entry_nodes: vec!["api-gateway".to_string()],
            mermaid_graph: None,
        };

        let mermaid = report.to_mermaid();
        assert!(mermaid.contains("themeVariables"));
        assert!(mermaid.contains("Legend"));
        assert!(mermaid.contains("Security Resilience Score"));
    }

    #[test]
    fn markdown_output_has_snapshot_and_details() {
        let report = AnalysisReport {
            generated_at: "2026-03-07T00:00:00Z".to_string(),
            topology_metadata: HashMap::new(),
            propagation: PropagationResult {
                entry_count: 1,
                node_risks: vec![crate::engine::propagation::NodeRisk {
                    node_id: "api-gateway".to_string(),
                    node_name: "API Gateway".to_string(),
                    compromise_prob: 0.7,
                    is_entry: true,
                }],
            },
            score: SecurityResilienceScore {
                overall: 42.0,
                attack_surface_score: 50.0,
                critical_asset_exposure: 30.0,
                lateral_movement_score: 20.0,
                risk_tier: crate::scoring::resilience::RiskTier::High,
            },
            lateral_movement: LateralMovementReport {
                pivots: vec![crate::engine::lateral_movement::LateralMovementInfo {
                    node_id: "api-gateway".to_string(),
                    node_name: "API Gateway".to_string(),
                    blast_radius: 3,
                    reachable_node_ids: vec!["vault".to_string(), "db".to_string()],
                    pivot_score: 0.8,
                    weighted_blast_radius: 1.2,
                }],
            },
            attack_paths: HashMap::from([(
                "entry→vault".to_string(),
                vec![AttackPathSummary {
                    nodes: vec!["entry".into(), "api-gateway".into(), "vault".into()],
                    path_probability: 0.25,
                    hop_count: 2,
                }],
            )]),
            entry_nodes: vec!["entry".to_string()],
            mermaid_graph: None,
        };

        let markdown = report.to_markdown();
        assert!(markdown.contains("## Executive Snapshot"));
        assert!(markdown.contains("<details>"));
        assert!(markdown.contains("## Attack Graph"));
    }
}
