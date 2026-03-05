//! Security Resilience Score calculator.
//!
//! Produces a scalar **Security Resilience Score (SRS)** in the range [0, 100]:
//!
//! - **100** — no node is at any risk of compromise.
//! - **0**   — every node is fully compromised.
//!
//! # Formula
//!
//! ```text
//! SRS = 100 * (1 - weighted_exposure)
//!
//! weighted_exposure =
//!     Σ(criticality_i * compromise_prob_i) / Σ(criticality_i)  if Σ criticality > 0
//!     else 0.0
//! ```
//!
//! Sub-scores are also computed for diagnostic purposes:
//!
//! | Sub-score                   | What it measures                                      |
//! |-----------------------------|-------------------------------------------------------|
//! | `attack_surface_score`      | Fraction of nodes with *any* non-zero exposure        |
//! | `critical_asset_exposure`   | Weighted exposure restricted to high-criticality nodes|
//! | `lateral_movement_score`    | Normalised average pivot score across all nodes       |

use serde::{Deserialize, Serialize};

use crate::engine::{lateral_movement::LateralMovementReport, propagation::PropagationResult};
use crate::graph::builder::TopologyGraph;

// ---------------------------------------------------------------------------
// Score struct
// ---------------------------------------------------------------------------

/// Composite Security Resilience Score with diagnostic sub-scores.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityResilienceScore {
    /// Overall resilience score (0–100, higher is better).
    pub overall: f64,

    /// Fraction (0–100) of the node population with compromise_prob > 0.
    /// Lower is better.
    pub attack_surface_score: f64,

    /// Criticality-weighted average exposure of high-value assets (0–100).
    /// Lower is better.
    pub critical_asset_exposure: f64,

    /// Normalised average pivot score across all nodes (0–100).
    /// Lower is better.
    pub lateral_movement_score: f64,

    /// Human-readable risk tier.
    pub risk_tier: RiskTier,
}

/// Risk classification based on the overall score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskTier {
    /// Overall >= 80
    Low,
    /// Overall in [60, 80)
    Medium,
    /// Overall in [40, 60)
    High,
    /// Overall < 40
    Critical,
}

impl std::fmt::Display for RiskTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RiskTier::Low => write!(f, "LOW"),
            RiskTier::Medium => write!(f, "MEDIUM"),
            RiskTier::High => write!(f, "HIGH"),
            RiskTier::Critical => write!(f, "CRITICAL"),
        }
    }
}

// ---------------------------------------------------------------------------
// Calculator
// ---------------------------------------------------------------------------

/// Compute the [`SecurityResilienceScore`] for a topology given propagation
/// and lateral movement results.
pub fn calculate(
    graph: &TopologyGraph,
    propagation: &PropagationResult,
    lateral: &LateralMovementReport,
) -> SecurityResilienceScore {
    let total_nodes = graph.node_count();

    if total_nodes == 0 {
        return SecurityResilienceScore {
            overall: 100.0,
            attack_surface_score: 0.0,
            critical_asset_exposure: 0.0,
            lateral_movement_score: 0.0,
            risk_tier: RiskTier::Low,
        };
    }

    // ---- Overall score -------------------------------------------------------
    // Criticality-weighted exposure
    let (weight_sum, exposure_sum) =
        propagation
            .node_risks
            .iter()
            .fold((0.0f64, 0.0f64), |(ws, es), risk| {
                let node = match graph.node_by_id(&risk.node_id) {
                    Some(n) => n,
                    None => return (ws, es),
                };
                let crit = node.criticality.max(1e-9); // avoid zero-weight nodes
                (ws + crit, es + crit * risk.compromise_prob)
            });

    let weighted_exposure = if weight_sum > 0.0 {
        exposure_sum / weight_sum
    } else {
        0.0
    };
    let overall = 100.0 * (1.0 - weighted_exposure);

    // ---- Attack surface score -----------------------------------------------
    let exposed_count = propagation
        .node_risks
        .iter()
        .filter(|r| r.compromise_prob > 1e-9)
        .count();
    let attack_surface_score = 100.0 * exposed_count as f64 / total_nodes as f64;

    // ---- Critical asset exposure --------------------------------------------
    let (crit_weight, crit_exposure) =
        propagation
            .node_risks
            .iter()
            .fold((0.0f64, 0.0f64), |(ws, es), risk| {
                let node = match graph.node_by_id(&risk.node_id) {
                    Some(n) => n,
                    None => return (ws, es),
                };
                if node.is_high_value() {
                    (ws + node.criticality, es + node.criticality * risk.compromise_prob)
                } else {
                    (ws, es)
                }
            });

    let critical_asset_exposure = if crit_weight > 0.0 {
        100.0 * crit_exposure / crit_weight
    } else {
        0.0 // no high-value nodes defined
    };

    // ---- Lateral movement score ----------------------------------------
    let average_pivot = if lateral.pivots.is_empty() {
        0.0
    } else {
        lateral.pivots.iter().map(|p| p.pivot_score).sum::<f64>() / lateral.pivots.len() as f64
    };
    let lateral_movement_score = 100.0 * average_pivot;

    // ---- Risk tier ----------------------------------------------------------
    let risk_tier = match overall as u32 {
        80..=100 => RiskTier::Low,
        60..=79 => RiskTier::Medium,
        40..=59 => RiskTier::High,
        _ => RiskTier::Critical,
    };

    SecurityResilienceScore {
        overall,
        attack_surface_score,
        critical_asset_exposure,
        lateral_movement_score,
        risk_tier,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{lateral_movement::analyze_lateral_movement, propagation::propagate_risk};
    use crate::graph::builder::TopologyGraph;

    fn score_from_json(json: &str, entries: &[&str]) -> SecurityResilienceScore {
        let g = TopologyGraph::from_json(json).unwrap();
        let prop = propagate_risk(&g, entries).unwrap();
        let lat = analyze_lateral_movement(&g, None);
        calculate(&g, &prop, &lat)
    }

    #[test]
    fn empty_graph_is_perfect_score() {
        let g = TopologyGraph::empty();
        let prop = propagate_risk(&g, &[]).unwrap();
        let lat = analyze_lateral_movement(&g, None);
        let score = calculate(&g, &prop, &lat);
        assert_eq!(score.overall, 100.0);
        assert_eq!(score.risk_tier, RiskTier::Low);
    }

    #[test]
    fn fully_compromised_chain_is_zero() {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend","criticality":0.5},
                {"id":"b","name":"B","node_type":"database","criticality":0.5}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":1.0}
            ]
        }"#;
        let score = score_from_json(json, &["a"]);
        // Both nodes are fully compromised → overall ≈ 0
        assert!(score.overall < 1.0);
        assert_eq!(score.risk_tier, RiskTier::Critical);
    }

    #[test]
    fn no_entry_nodes_is_maximum_score() {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend","criticality":0.9},
                {"id":"b","name":"B","node_type":"database","criticality":0.9}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":0.9}
            ]
        }"#;
        let score = score_from_json(json, &[]);
        // No entry nodes → all nodes at 0.0 compromise → overall = 100
        assert!((score.overall - 100.0).abs() < 1e-9);
    }

    #[test]
    fn score_in_valid_range() {
        let json = r#"
        {
            "nodes": [
                {"id":"gw","name":"GW","node_type":"api_gateway","criticality":0.7},
                {"id":"svc","name":"SVC","node_type":"service","criticality":0.6},
                {"id":"db","name":"DB","node_type":"database","criticality":0.95}
            ],
            "edges": [
                {"source":"gw","target":"svc","edge_type":"access","weight":0.7},
                {"source":"svc","target":"db","edge_type":"read_write","weight":0.5}
            ]
        }"#;
        let score = score_from_json(json, &["gw"]);
        assert!(score.overall >= 0.0 && score.overall <= 100.0);
        assert!(score.attack_surface_score >= 0.0 && score.attack_surface_score <= 100.0);
        assert!(score.critical_asset_exposure >= 0.0 && score.critical_asset_exposure <= 100.0);
    }
}
