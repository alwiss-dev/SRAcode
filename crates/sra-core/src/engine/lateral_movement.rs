//! Lateral movement analysis.
//!
//! Identifies nodes that serve as high-value **pivot points**: assets which,
//! once compromised, dramatically increase attacker reach across the topology.
//!
//! # Metrics computed
//! - **Pivot score**: how many *additional* nodes become reachable when this
//!   node is added to the entry set (gain in reachable node count).
//! - **Blast radius**: the set of node ids reachable from this node.

use std::collections::{HashMap, HashSet, VecDeque};

use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};

use crate::graph::builder::TopologyGraph;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Lateral-movement information for a single node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LateralMovementInfo {
    /// Stable node id.
    pub node_id: String,
    /// Node name.
    pub node_name: String,
    /// Number of additional nodes reachable from this node (excl. itself).
    pub blast_radius: usize,
    /// The set of node ids in the blast radius.
    pub reachable_node_ids: Vec<String>,
    /// How much the blast radius grows when this node is added to the entry set.
    /// Computed relative to a baseline of zero entry nodes.
    pub pivot_score: f64,
    /// Probability-weighted blast radius: Σ compromise_prob(reachable_node).
    /// Only populated when `analyze_lateral_movement` is called with a probs map;
    /// 0.0 otherwise (and when deserialising older reports).
    #[serde(default)]
    pub weighted_blast_radius: f64,
}

/// Collection of lateral movement results, sorted by descending pivot score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LateralMovementReport {
    pub pivots: Vec<LateralMovementInfo>,
}

impl LateralMovementReport {
    /// Return only pivots whose blast_radius exceeds `threshold`.
    pub fn high_impact_pivots(&self, threshold: usize) -> Vec<&LateralMovementInfo> {
        self.pivots
            .iter()
            .filter(|p| p.blast_radius >= threshold)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Compute lateral movement metrics for every node in the topology.
///
/// For each node, performs a BFS/DFS from that node and records all reachable
/// nodes.  The `pivot_score` is normalised by the total node count so it is
/// always in [0.0, 1.0].
///
/// * `probs` — optional map of `node_id → compromise_probability` from a
///   prior propagation run.  When provided, each result also includes a
///   `weighted_blast_radius` (sum of compromise probs across reachable nodes).
pub fn analyze_lateral_movement(
    graph: &TopologyGraph,
    probs: Option<&HashMap<String, f64>>,
) -> LateralMovementReport {
    let total = graph.node_count();

    let mut pivots: Vec<LateralMovementInfo> = graph
        .inner
        .node_indices()
        .map(|idx| {
            let reachable = bfs_reachable(graph, idx);
            let blast = reachable.len();
            let pivot_score = if total > 1 {
                blast as f64 / (total - 1) as f64
            } else {
                0.0
            };
            let reachable_ids: Vec<String> = reachable
                .iter()
                .map(|&r| graph.inner[r].id.clone())
                .collect();

            LateralMovementInfo {
                node_id: graph.inner[idx].id.clone(),
                node_name: graph.inner[idx].name.clone(),
                blast_radius: blast,
                reachable_node_ids: reachable_ids,
                pivot_score,
                weighted_blast_radius: probs.map_or(0.0, |p| {
                    reachable
                        .iter()
                        .map(|&r| p.get(graph.inner[r].id.as_str()).copied().unwrap_or(0.0))
                        .sum::<f64>()
                }),
            }
        })
        .collect();

    pivots.sort_by(|a, b| {
        b.pivot_score
            .partial_cmp(&a.pivot_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    LateralMovementReport { pivots }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// BFS from `start` returning all reachable nodes (excluding `start` itself).
fn bfs_reachable(graph: &TopologyGraph, start: NodeIndex) -> Vec<NodeIndex> {
    let mut visited: HashSet<NodeIndex> = HashSet::new();
    let mut queue: VecDeque<NodeIndex> = VecDeque::new();
    queue.push_back(start);
    visited.insert(start);

    while let Some(current) = queue.pop_front() {
        for edge in graph.inner.edges(current) {
            let next = edge.target();
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    visited.remove(&start);
    visited.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::builder::TopologyGraph;

    #[test]
    fn linear_blast_radius() {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend"},
                {"id":"b","name":"B","node_type":"backend"},
                {"id":"c","name":"C","node_type":"database"}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":0.8},
                {"source":"b","target":"c","edge_type":"read_write","weight":0.6}
            ]
        }"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let report = analyze_lateral_movement(&g, None);

        let a_info = report.pivots.iter().find(|p| p.node_id == "a").unwrap();
        assert_eq!(a_info.blast_radius, 2); // can reach b and c

        let c_info = report.pivots.iter().find(|p| p.node_id == "c").unwrap();
        assert_eq!(c_info.blast_radius, 0); // dead-end
    }

    #[test]
    fn pivot_score_within_bounds() {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend"},
                {"id":"b","name":"B","node_type":"backend"}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":0.8}
            ]
        }"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let report = analyze_lateral_movement(&g, None);
        for p in &report.pivots {
            assert!((0.0..=1.0).contains(&p.pivot_score));
        }
    }

    #[test]
    fn sorted_by_pivot_score_descending() {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend"},
                {"id":"b","name":"B","node_type":"backend"},
                {"id":"c","name":"C","node_type":"database"}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":0.8},
                {"source":"b","target":"c","edge_type":"read_write","weight":0.6}
            ]
        }"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let report = analyze_lateral_movement(&g, None);
        let scores: Vec<f64> = report.pivots.iter().map(|p| p.pivot_score).collect();
        for w in scores.windows(2) {
            assert!(w[0] >= w[1]);
        }
    }

    #[test]
    fn weighted_blast_radius_populated_when_probs_given() {
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend"},
                {"id":"b","name":"B","node_type":"backend"},
                {"id":"c","name":"C","node_type":"database"}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":0.8},
                {"source":"b","target":"c","edge_type":"read_write","weight":0.6}
            ]
        }"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let probs: HashMap<String, f64> = [("a".to_string(), 1.0), ("b".to_string(), 0.8), ("c".to_string(), 0.6)]
            .into_iter()
            .collect();
        let report = analyze_lateral_movement(&g, Some(&probs));
        let a_info = report.pivots.iter().find(|p| p.node_id == "a").unwrap();
        // Reachable from a: b (0.8) + c (0.6) = 1.4
        assert!((a_info.weighted_blast_radius - 1.4).abs() < 1e-9);
        let c_info = report.pivots.iter().find(|p| p.node_id == "c").unwrap();
        assert!((c_info.weighted_blast_radius - 0.0).abs() < 1e-9);
    }
}
