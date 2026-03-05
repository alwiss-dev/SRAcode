//! Bayesian risk propagation engine.
//!
//! Computes, for every node, the probability that an attacker who controls one
//! or more **entry nodes** can compromise it.
//!
//! # Model
//! The propagation rule is:
//!
//! ```text
//! P(compromise node v) = 1 - ∏(1 - P(compromise u) * w(u→v))
//!                              for each predecessor u
//! ```
//!
//! Where `w(u→v)` is the edge weight (attack-transition probability).
//!
//! This is the complement of *no attack path reaching v*, under the assumption
//! that each incoming attack is an independent Bernoulli trial.
//!
//! # Algorithm
//! A modified Kahn's BFS (topological-order relaxation) is used so that each
//! node is visited only after all its predecessors have been evaluated.  For
//! graphs that contain cycles (not recommended for a strict attack graph, but
//! tolerated), a fixed number of relaxation rounds is applied instead.

use std::collections::HashMap;

use anyhow::Result;
use petgraph::graph::NodeIndex;
use petgraph::visit::{EdgeRef, Topo};
use serde::{Deserialize, Serialize};

use crate::graph::builder::TopologyGraph;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Per-node result after propagation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRisk {
    /// The node's stable id.
    pub node_id: String,
    /// Human-readable name.
    pub node_name: String,
    /// Probability (0.0–1.0) of compromise after propagation.
    pub compromise_prob: f64,
    /// Whether this node was a designated entry point.
    pub is_entry: bool,
}

/// Full result of a propagation run over a topology.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropagationResult {
    /// All nodes, ordered by descending compromise probability.
    pub node_risks: Vec<NodeRisk>,
    /// Number of entry nodes provided.
    pub entry_count: usize,
}

impl PropagationResult {
    /// Look up the compromise probability for a specific node id.
    pub fn prob_for(&self, node_id: &str) -> Option<f64> {
        self.node_risks
            .iter()
            .find(|r| r.node_id == node_id)
            .map(|r| r.compromise_prob)
    }

    /// Return only nodes whose `compromise_prob` exceeds `threshold`.
    pub fn at_risk_above(&self, threshold: f64) -> Vec<&NodeRisk> {
        self.node_risks
            .iter()
            .filter(|r| r.compromise_prob > threshold)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Propagate attacker reach from `entry_node_ids` through the topology.
///
/// - `entry_node_ids`: nodes the attacker is assumed to already control
///   (their initial `compromise_prob` is overridden to 1.0).
/// - Returns a [`PropagationResult`] with updated probabilities for every node.
pub fn propagate_risk(
    graph: &TopologyGraph,
    entry_node_ids: &[&str],
) -> Result<PropagationResult> {
    // Initialise per-node compromise probabilities.
    let mut probs: HashMap<NodeIndex, f64> = HashMap::new();
    for idx in graph.inner.node_indices() {
        let data = &graph.inner[idx];
        probs.insert(idx, data.compromise_probability);
    }

    // Override entry nodes to fully compromised.
    let entry_set: std::collections::HashSet<NodeIndex> = entry_node_ids
        .iter()
        .filter_map(|id| graph.index_of(id))
        .collect();
    for &idx in &entry_set {
        probs.insert(idx, 1.0);
    }

    // Topological traversal.
    let mut topo = Topo::new(&graph.inner);
    while let Some(node) = topo.next(&graph.inner) {
        if entry_set.contains(&node) {
            continue; // entry nodes stay at 1.0
        }

        // P(not reached) = ∏(1 - P(pred) * w(pred→node))
        let prob_not_reached: f64 = graph
            .inner
            .edges_directed(node, petgraph::Direction::Incoming)
            .map(|e| {
                let pred_prob = probs.get(&e.source()).copied().unwrap_or(0.0);
                1.0 - pred_prob * e.weight().weight
            })
            .product();

        // P(reached) = inherent probability OR propagated, whichever is higher.
        let inherited = probs.get(&node).copied().unwrap_or(0.0);
        let propagated = 1.0 - prob_not_reached;
        probs.insert(node, inherited.max(propagated));
    }

    // For graphs with cycles, do additional Bellman-Ford-style rounds.
    // Maximum rounds = node_count to ensure convergence.
    for _ in 0..graph.node_count() {
        let mut changed = false;
        for node in graph.inner.node_indices() {
            if entry_set.contains(&node) {
                continue;
            }
            let prob_not_reached: f64 = graph
                .inner
                .edges_directed(node, petgraph::Direction::Incoming)
                .map(|e| {
                    let pred_prob = probs.get(&e.source()).copied().unwrap_or(0.0);
                    1.0 - pred_prob * e.weight().weight
                })
                .product();
            let propagated = 1.0 - prob_not_reached;
            let prev = probs.get(&node).copied().unwrap_or(0.0);
            if propagated > prev + 1e-9 {
                probs.insert(node, propagated);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Build result
    let mut node_risks: Vec<NodeRisk> = graph
        .inner
        .node_indices()
        .map(|idx| {
            let data = &graph.inner[idx];
            NodeRisk {
                node_id: data.id.clone(),
                node_name: data.name.clone(),
                compromise_prob: probs.get(&idx).copied().unwrap_or(0.0),
                is_entry: entry_set.contains(&idx),
            }
        })
        .collect();

    node_risks.sort_by(|a, b| {
        b.compromise_prob
            .partial_cmp(&a.compromise_prob)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    Ok(PropagationResult {
        entry_count: entry_set.len(),
        node_risks,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::builder::TopologyGraph;

    fn simple_chain() -> TopologyGraph {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend","compromise_probability":0.0},
                {"id":"b","name":"B","node_type":"backend","compromise_probability":0.0},
                {"id":"c","name":"C","node_type":"database","compromise_probability":0.0}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":1.0},
                {"source":"b","target":"c","edge_type":"read_write","weight":1.0}
            ]
        }"#;
        TopologyGraph::from_json(json).unwrap()
    }

    #[test]
    fn entry_node_is_fully_compromised() {
        let g = simple_chain();
        let result = propagate_risk(&g, &["a"]).unwrap();
        assert_eq!(result.prob_for("a"), Some(1.0));
    }

    #[test]
    fn downstream_propagation_full_weight() {
        // With weight=1.0 on every edge, all downstream nodes should reach 1.0.
        let g = simple_chain();
        let result = propagate_risk(&g, &["a"]).unwrap();
        assert!((result.prob_for("b").unwrap() - 1.0).abs() < 1e-9);
        assert!((result.prob_for("c").unwrap() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn partial_weight_reduces_probability() {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend"},
                {"id":"b","name":"B","node_type":"database"}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":0.4}
            ]
        }"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let result = propagate_risk(&g, &["a"]).unwrap();
        // P(b) = 1.0 * 0.4 = 0.4
        assert!((result.prob_for("b").unwrap() - 0.4).abs() < 1e-9);
    }

    #[test]
    fn isolated_node_stays_at_zero() {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend"},
                {"id":"z","name":"Z","node_type":"database"}
            ],
            "edges": []
        }"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let result = propagate_risk(&g, &["a"]).unwrap();
        assert_eq!(result.prob_for("z"), Some(0.0));
    }

    #[test]
    fn prob_for_nonexistent_node_is_none() {
        let json = r#"{"nodes":[{"id":"a","name":"A","node_type":"service"}],"edges":[]}"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let result = propagate_risk(&g, &["a"]).unwrap();
        assert!(result.prob_for("nonexistent").is_none());
    }
}
