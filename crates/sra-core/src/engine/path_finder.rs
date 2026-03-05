//! Path-finding in the attack graph.
//!
//! Exposes two algorithms:
//! - [`find_all_paths`]  — DFS-based enumeration of all simple paths between two nodes.
//! - [`find_shortest_path`] — Dijkstra's algorithm weighted by `-ln(weight)` so that
//!   high-probability edges are "short" (minimising –log gives the most-likely path).

use anyhow::{anyhow, Result};
use petgraph::algo::dijkstra;
use petgraph::visit::EdgeRef;
use std::collections::HashSet;

use crate::graph::builder::TopologyGraph;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A single attack path from source to target.
#[derive(Debug, Clone)]
pub struct AttackPath {
    /// Ordered list of node ids from source to target (inclusive).
    pub nodes: Vec<String>,

    /// The product of all edge weights along this path.
    /// Represents the joint probability of successfully traversing every hop
    /// (assuming hop independence).
    pub path_probability: f64,
}

impl AttackPath {
    /// Number of hops (= number of edges) on this path.
    pub fn hop_count(&self) -> usize {
        self.nodes.len().saturating_sub(1)
    }
}

impl std::fmt::Display for AttackPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (p={:.3}, hops={})",
            self.nodes.join(" → "),
            self.path_probability,
            self.hop_count()
        )
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Enumerate **all simple** (cycle-free) paths from `source_id` to `target_id`.
///
/// Returns `Ok(Vec<AttackPath>)`.  The returned vector is **unsorted**; callers
/// may sort by `path_probability` descending to surface the most-likely paths.
///
/// * `max_paths` — when `Some(n)`, enumeration stops after `n` paths have been
///   collected, preventing exponential blowup on highly-connected graphs.  Pass
///   `None` to enumerate all simple paths (use with care on large topologies).
///
/// # Note on complexity
/// DFS over all simple paths is potentially exponential in the number of nodes.
/// This is acceptable for security topology graphs which are typically small
/// (< 1000 nodes).  For very large graphs set `max_paths` to a reasonable limit.
pub fn find_all_paths(
    graph: &TopologyGraph,
    source_id: &str,
    target_id: &str,
    max_paths: Option<usize>,
) -> Result<Vec<AttackPath>> {
    let src = graph
        .index_of(source_id)
        .ok_or_else(|| anyhow!("Source node '{}' not found", source_id))?;
    let tgt = graph
        .index_of(target_id)
        .ok_or_else(|| anyhow!("Target node '{}' not found", target_id))?;

    let mut results = Vec::new();
    let mut visited = HashSet::new();
    let mut current_path = vec![src];

    dfs_all_paths(graph, src, tgt, &mut visited, &mut current_path, &mut results, max_paths);

    Ok(results)
}

/// Find the **highest-probability** path from `source_id` to `target_id`
/// using Dijkstra's algorithm with edge cost = `–ln(weight + ε)`.
///
/// A higher weight (more traversable edge) maps to a lower cost, so Dijkstra
/// finds the minimum-cost (= maximum-probability) route.
///
/// Returns `Ok(None)` when no path exists.
pub fn find_shortest_path(
    graph: &TopologyGraph,
    source_id: &str,
    target_id: &str,
) -> Result<Option<AttackPath>> {
    // Run Dijkstra to get cost-distances from source
    let src = graph
        .index_of(source_id)
        .ok_or_else(|| anyhow!("Source node '{}' not found", source_id))?;
    let tgt = graph
        .index_of(target_id)
        .ok_or_else(|| anyhow!("Target node '{}' not found", target_id))?;

    // Edge cost function: -ln(w + ε) converts probability → length.
    const EPSILON: f64 = 1e-9;
    let edge_cost = |edge: petgraph::graph::EdgeReference<'_, crate::graph::edge::EdgeData>| {
        let w = edge.weight().weight;
        -(w + EPSILON).ln()
    };

    let costs = dijkstra(&graph.inner, src, Some(tgt), edge_cost);

    if !costs.contains_key(&tgt) {
        return Ok(None);
    }

    // Reconstruct path via greedy back-tracking.
    let path_nodes = reconstruct_path(graph, src, tgt);
    let prob = path_nodes
        .windows(2)
        .map(|pair| {
            let s = pair[0];
            let t = pair[1];
            graph
                .inner
                .edges(s)
                .find(|e| e.target() == t)
                .map(|e| e.weight().weight)
                .unwrap_or(0.0)
        })
        .product::<f64>();

    let node_ids = path_nodes
        .iter()
        .map(|&idx| graph.inner[idx].id.clone())
        .collect();

    Ok(Some(AttackPath {
        nodes: node_ids,
        path_probability: prob,
    }))
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

fn dfs_all_paths(
    graph: &TopologyGraph,
    current: petgraph::graph::NodeIndex,
    target: petgraph::graph::NodeIndex,
    visited: &mut HashSet<petgraph::graph::NodeIndex>,
    path: &mut Vec<petgraph::graph::NodeIndex>,
    results: &mut Vec<AttackPath>,
    max_paths: Option<usize>,
) {
    // Early exit: stop once the requested number of paths has been collected.
    if let Some(max) = max_paths {
        if results.len() >= max {
            return;
        }
    }

    if current == target {
        // Build the AttackPath from the current DFS stack.
        let node_ids: Vec<String> = path.iter().map(|&idx| graph.inner[idx].id.clone()).collect();
        let prob = path
            .windows(2)
            .map(|pair| {
                let s = pair[0];
                let t = pair[1];
                graph
                    .inner
                    .edges(s)
                    .find(|e| e.target() == t)
                    .map(|e| e.weight().weight)
                    .unwrap_or(0.0)
            })
            .product::<f64>();
        // Guarantee a non-trivial product for single-hop paths.
        let prob = if path.len() == 1 { 1.0 } else { prob };
        results.push(AttackPath {
            nodes: node_ids,
            path_probability: prob,
        });
        return;
    }

    visited.insert(current);
    for edge in graph.inner.edges(current) {
        let next = edge.target();
        if !visited.contains(&next) {
            path.push(next);
            dfs_all_paths(graph, next, target, visited, path, results, max_paths);
            path.pop();
        }
    }
    visited.remove(&current);
}

fn reconstruct_path(
    graph: &TopologyGraph,
    src: petgraph::graph::NodeIndex,
    tgt: petgraph::graph::NodeIndex,
) -> Vec<petgraph::graph::NodeIndex> {
    const EPSILON: f64 = 1e-9;
    let edge_cost = |edge: petgraph::graph::EdgeReference<'_, crate::graph::edge::EdgeData>| {
        let w = edge.weight().weight;
        -(w + EPSILON).ln()
    };

    // Greedy forward reconstruction: at each node pick the lowest-cost outgoing
    // edge that leads toward the target (second Dijkstra pass on the path).
    let mut path = vec![src];
    let mut current = src;

    // Safety limit to prevent infinite loops on malformed graphs.
    let limit = graph.node_count() + 1;

    while current != tgt && path.len() <= limit {
        let costs_from_current = dijkstra(&graph.inner, current, Some(tgt), edge_cost);
        let best_next = graph
            .inner
            .edges(current)
            .filter_map(|e| {
                let n = e.target();
                costs_from_current.get(&n).map(|&c| (n, c))
            })
            .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));

        match best_next {
            Some((next, _)) => {
                path.push(next);
                current = next;
            }
            None => break,
        }
    }

    path
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::builder::TopologyGraph;

    fn linear_graph() -> TopologyGraph {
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
        TopologyGraph::from_json(json).unwrap()
    }

    #[test]
    fn all_paths_linear_finds_one() {
        let g = linear_graph();
        let paths = find_all_paths(&g, "a", "c", None).unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].nodes, vec!["a", "b", "c"]);
        assert!((paths[0].path_probability - 0.48).abs() < 1e-9);
    }

    #[test]
    fn all_paths_no_path_returns_empty() {
        let g = linear_graph();
        let paths = find_all_paths(&g, "c", "a", None).unwrap();
        assert!(paths.is_empty());
    }

    #[test]
    fn shortest_path_found() {
        let g = linear_graph();
        let result = find_shortest_path(&g, "a", "c").unwrap();
        assert!(result.is_some());
        let path = result.unwrap();
        assert_eq!(path.nodes.first().unwrap(), "a");
        assert_eq!(path.nodes.last().unwrap(), "c");
    }

    #[test]
    fn shortest_path_not_found() {
        let g = linear_graph();
        let result = find_shortest_path(&g, "c", "a").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn fork_graph_finds_both_paths() {
        // a→b→d and a→c→d
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend"},
                {"id":"b","name":"B","node_type":"service"},
                {"id":"c","name":"C","node_type":"service"},
                {"id":"d","name":"D","node_type":"database"}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":0.9},
                {"source":"a","target":"c","edge_type":"access","weight":0.5},
                {"source":"b","target":"d","edge_type":"read_write","weight":0.8},
                {"source":"c","target":"d","edge_type":"read_write","weight":0.4}
            ]
        }"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let paths = find_all_paths(&g, "a", "d", None).unwrap();
        assert_eq!(paths.len(), 2);
    }

    #[test]
    fn max_paths_limits_results() {
        // Fork graph has 2 paths; limit to 1 and verify early-exit.
        let json = r#"
        {
            "nodes": [
                {"id":"a","name":"A","node_type":"frontend"},
                {"id":"b","name":"B","node_type":"service"},
                {"id":"c","name":"C","node_type":"service"},
                {"id":"d","name":"D","node_type":"database"}
            ],
            "edges": [
                {"source":"a","target":"b","edge_type":"access","weight":0.9},
                {"source":"a","target":"c","edge_type":"access","weight":0.5},
                {"source":"b","target":"d","edge_type":"read_write","weight":0.8},
                {"source":"c","target":"d","edge_type":"read_write","weight":0.4}
            ]
        }"#;
        let g = TopologyGraph::from_json(json).unwrap();
        let paths = find_all_paths(&g, "a", "d", Some(1)).unwrap();
        assert_eq!(paths.len(), 1);
    }
}
