//! Edge model for the attack graph.
//!
//! Each directed edge represents a relationship between two assets and carries
//! a `weight` (0.0–1.0) that models the per-hop attack-transition probability:
//!   - 1.0 → fully open / trivially exploitable connection
//!   - 0.0 → no realistic attack path over this edge

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// EdgeType
// ---------------------------------------------------------------------------

/// The semantic relationship between two nodes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeType {
    /// Direct access (e.g. network reachability, port open)
    Access,
    /// Two-way or one-way communication channel
    Communicate,
    /// One node can orchestrate or configure another
    Control,
    /// Data read and/or write relationship
    ReadWrite,
    /// Implicit trust delegation (e.g. signed token, service account)
    Trust,
    /// Build/deploy/runtime dependency
    Dependency,
    /// Relationship that does not fit the above categories
    Custom(String),
}

impl std::fmt::Display for EdgeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Access => write!(f, "Access"),
            Self::Communicate => write!(f, "Communicate"),
            Self::Control => write!(f, "Control"),
            Self::ReadWrite => write!(f, "ReadWrite"),
            Self::Trust => write!(f, "Trust"),
            Self::Dependency => write!(f, "Dependency"),
            Self::Custom(s) => write!(f, "Custom({})", s),
        }
    }
}

// ---------------------------------------------------------------------------
// EdgeData
// ---------------------------------------------------------------------------

/// All data associated with a directed topology edge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeData {
    /// Semantic type of the relationship.
    pub edge_type: EdgeType,

    /// Per-hop attack transition probability (0.0–1.0).
    ///
    /// Interpretation:
    ///   - **0.0** – this edge provides no attack path at all (e.g. fully air-gapped).
    ///   - **0.5** – moderate exploitation difficulty (e.g. requires stolen credentials).
    ///   - **1.0** – trivially traversable (e.g. unauthenticated HTTP endpoint).
    #[serde(default = "default_weight")]
    pub weight: f64,

    /// When `true` the edge is traversable in both directions during propagation.
    #[serde(default)]
    pub bidirectional: bool,

    /// Optional human-readable description of this edge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_weight() -> f64 {
    0.5
}

impl EdgeData {
    /// Construct a simple directed edge with a given type and weight.
    pub fn new(edge_type: EdgeType, weight: f64) -> Self {
        assert!(
            (0.0..=1.0).contains(&weight),
            "edge weight must be in [0.0, 1.0], got {}",
            weight
        );
        Self {
            edge_type,
            weight,
            bidirectional: false,
            description: None,
        }
    }

    /// Mark this edge as bidirectional.
    pub fn bidirectional(mut self) -> Self {
        self.bidirectional = true;
        self
    }

    /// Attach a human-readable description.
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_defaults() {
        let e = EdgeData::new(EdgeType::Access, 0.7);
        assert_eq!(e.weight, 0.7);
        assert!(!e.bidirectional);
        assert!(e.description.is_none());
    }

    #[test]
    fn edge_builder_chain() {
        let e = EdgeData::new(EdgeType::Trust, 0.9)
            .bidirectional()
            .with_description("service account delegation");
        assert!(e.bidirectional);
        assert_eq!(e.description.as_deref(), Some("service account delegation"));
    }

    #[test]
    #[should_panic(expected = "edge weight must be in [0.0, 1.0]")]
    fn edge_invalid_weight() {
        let _ = EdgeData::new(EdgeType::Access, 1.5);
    }

    #[test]
    fn edge_roundtrip_json() {
        let e = EdgeData::new(EdgeType::ReadWrite, 0.4).bidirectional();
        let json = serde_json::to_string(&e).expect("serialize");
        let back: EdgeData = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.edge_type, EdgeType::ReadWrite);
        assert!(back.bidirectional);
    }
}
