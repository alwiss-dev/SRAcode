//! Attack-graph builder.
//!
//! `TopologyGraph` wraps a `petgraph::DiGraph` and provides:
//! - JSON / YAML deserialization from the SRA topology schema
//! - Programmatic node / edge insertion
//! - Lookup helpers used by the engine modules

use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};
use tracing::debug;

use super::edge::EdgeData;
use super::node::NodeData;

// ---------------------------------------------------------------------------
// Wire-format structs (what we read from JSON / YAML)
// ---------------------------------------------------------------------------

/// Raw edge as it appears in a topology input file.
#[derive(Debug, Deserialize, Serialize)]
pub struct RawEdge {
    pub source: String,
    pub target: String,
    #[serde(flatten)]
    pub data: EdgeData,
}

/// Root structure of a topology input file.
#[derive(Debug, Deserialize, Serialize)]
pub struct TopologyInput {
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
    pub nodes: Vec<NodeData>,
    pub edges: Vec<RawEdge>,
}

// ---------------------------------------------------------------------------
// TopologyGraph
// ---------------------------------------------------------------------------

/// The main attack-graph data structure.
///
/// Internally backed by a directed `petgraph::DiGraph`.  All node and edge
/// data owns its values so the graph is self-contained after construction.
#[derive(Debug)]
pub struct TopologyGraph {
    /// The underlying directed graph.
    pub inner: DiGraph<NodeData, EdgeData>,

    /// Maps the stable `NodeData.id` string to a `NodeIndex` in `inner`.
    pub node_index_map: HashMap<String, NodeIndex>,

    /// Arbitrary topology-level metadata from the input file.
    pub metadata: HashMap<String, serde_json::Value>,
}

impl TopologyGraph {
    // ------------------------------------------------------------------
    // Constructors
    // ------------------------------------------------------------------

    /// Create an empty graph with no nodes or edges.
    pub fn empty() -> Self {
        Self {
            inner: DiGraph::new(),
            node_index_map: HashMap::new(),
            metadata: HashMap::new(),
        }
    }

    /// Build a `TopologyGraph` from a parsed [`TopologyInput`].
    pub fn from_input(input: TopologyInput) -> Result<Self> {
        let mut graph = Self::empty();
        graph.metadata = input.metadata;

        for node in input.nodes {
            graph.add_node(node);
        }

        for raw_edge in input.edges {
            graph
                .add_edge(&raw_edge.source, &raw_edge.target, raw_edge.data)
                .with_context(|| {
                    format!(
                        "Failed to add edge '{}' → '{}'",
                        raw_edge.source, raw_edge.target
                    )
                })?;
        }

        debug!(
            nodes = graph.inner.node_count(),
            edges = graph.inner.edge_count(),
            "Topology graph built"
        );

        Ok(graph)
    }

    /// Deserialize a topology from a JSON string.
    pub fn from_json(json: &str) -> Result<Self> {
        let input: TopologyInput =
            serde_json::from_str(json).context("Failed to parse topology JSON")?;
        Self::from_input(input)
    }

    /// Deserialize a topology from a YAML string.
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        let input: TopologyInput =
            serde_yaml::from_str(yaml).context("Failed to parse topology YAML")?;
        Self::from_input(input)
    }

    // ------------------------------------------------------------------
    // Mutation
    // ------------------------------------------------------------------

    /// Add a node.  Returns the `NodeIndex` assigned by petgraph.
    ///
    /// If a node with the same `id` already exists this is a no-op and the
    /// existing index is returned.
    pub fn add_node(&mut self, data: NodeData) -> NodeIndex {
        if let Some(&idx) = self.node_index_map.get(&data.id) {
            return idx;
        }
        let id = data.id.clone();
        let idx = self.inner.add_node(data);
        self.node_index_map.insert(id, idx);
        idx
    }

    /// Add a directed edge between two nodes identified by their string ids.
    ///
    /// Returns an error if either node id does not exist.
    pub fn add_edge(&mut self, source_id: &str, target_id: &str, data: EdgeData) -> Result<()> {
        let src = self
            .node_index_map
            .get(source_id)
            .copied()
            .ok_or_else(|| anyhow!("Source node '{}' not found in graph", source_id))?;
        let tgt = self
            .node_index_map
            .get(target_id)
            .copied()
            .ok_or_else(|| anyhow!("Target node '{}' not found in graph", target_id))?;

        let bidirectional = data.bidirectional;
        if bidirectional {
            // Add the reverse edge with the same weight / type.
            let reverse = EdgeData {
                bidirectional: false, // avoid infinite recursion
                ..data.clone()
            };
            self.inner.add_edge(tgt, src, reverse);
        }
        self.inner.add_edge(src, tgt, data);
        Ok(())
    }

    // ------------------------------------------------------------------
    // Lookup helpers
    // ------------------------------------------------------------------

    /// Look up a node by its stable string id.
    pub fn node_by_id(&self, id: &str) -> Option<&NodeData> {
        let idx = self.node_index_map.get(id)?;
        self.inner.node_weight(*idx)
    }

    /// Iterate over all nodes.
    pub fn nodes(&self) -> impl Iterator<Item = &NodeData> {
        self.inner.node_weights()
    }

    /// Returns the `NodeIndex` for a given node id, if it exists.
    pub fn index_of(&self, id: &str) -> Option<NodeIndex> {
        self.node_index_map.get(id).copied()
    }

    /// Return all direct successor node ids of `node_id`.
    pub fn successors(&self, node_id: &str) -> Vec<String> {
        if let Some(&idx) = self.node_index_map.get(node_id) {
            self.inner
                .edges(idx)
                .map(|e| self.inner[e.target()].id.clone())
                .collect()
        } else {
            vec![]
        }
    }

    /// Convenience: number of nodes in the graph.
    pub fn node_count(&self) -> usize {
        self.inner.node_count()
    }

    /// Convenience: number of edges in the graph.
    pub fn edge_count(&self) -> usize {
        self.inner.edge_count()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{
        edge::{EdgeData, EdgeType},
        node::{NodeData, NodeType},
    };

    fn minimal_json() -> &'static str {
        r#"
        {
            "nodes": [
                {"id": "fe-1", "name": "Frontend",  "node_type": "frontend",  "criticality": 0.3},
                {"id": "be-1", "name": "Backend",   "node_type": "backend",   "criticality": 0.7},
                {"id": "db-1", "name": "Database",  "node_type": "database",  "criticality": 0.95}
            ],
            "edges": [
                {"source": "fe-1", "target": "be-1", "edge_type": "access",    "weight": 0.8},
                {"source": "be-1", "target": "db-1", "edge_type": "read_write","weight": 0.6}
            ]
        }
        "#
    }

    #[test]
    fn from_json_node_edge_count() {
        let g = TopologyGraph::from_json(minimal_json()).expect("build graph");
        assert_eq!(g.node_count(), 3);
        assert_eq!(g.edge_count(), 2);
    }

    #[test]
    fn node_lookup() {
        let g = TopologyGraph::from_json(minimal_json()).expect("build graph");
        let db = g.node_by_id("db-1").expect("database node");
        assert_eq!(db.name, "Database");
        assert_eq!(db.node_type, NodeType::Database);
    }

    #[test]
    fn successor_lookup() {
        let g = TopologyGraph::from_json(minimal_json()).expect("build graph");
        let succs = g.successors("be-1");
        assert_eq!(succs, vec!["db-1"]);
    }

    #[test]
    fn duplicate_node_insert_is_noop() {
        let mut g = TopologyGraph::empty();
        let n = NodeData::new("svc", "My Service", NodeType::Service);
        let idx1 = g.add_node(n.clone());
        let idx2 = g.add_node(n);
        assert_eq!(idx1, idx2);
        assert_eq!(g.node_count(), 1);
    }

    #[test]
    fn missing_source_node_returns_error() {
        let mut g = TopologyGraph::empty();
        g.add_node(NodeData::new("tgt", "Target", NodeType::Backend));
        let e = EdgeData::new(EdgeType::Access, 0.5);
        assert!(g.add_edge("nonexistent", "tgt", e).is_err());
    }

    #[test]
    fn bidirectional_edge_adds_reverse() {
        let mut g = TopologyGraph::empty();
        g.add_node(NodeData::new("a", "A", NodeType::Service));
        g.add_node(NodeData::new("b", "B", NodeType::Service));
        let e = EdgeData::new(EdgeType::Communicate, 0.5).bidirectional();
        g.add_edge("a", "b", e).expect("add edge");
        // Should have a→b and b→a
        assert_eq!(g.edge_count(), 2);
    }

    #[test]
    fn from_yaml_parses_correctly() {
        let yaml = r#"
nodes:
  - id: gw-1
    name: API Gateway
    node_type: api_gateway
    criticality: 0.8
  - id: fn-1
    name: Lambda
    node_type: cloud_function
    criticality: 0.6
edges:
  - source: gw-1
    target: fn-1
    edge_type: access
    weight: 0.7
"#;
        let g = TopologyGraph::from_yaml(yaml).expect("build graph");
        assert_eq!(g.node_count(), 2);
        assert_eq!(g.edge_count(), 1);
    }
}
