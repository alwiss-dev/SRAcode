//! Node model for the attack graph.
//!
//! Each node represents a logical entity in the system under analysis:
//! services, databases, user roles, cloud functions, IoT devices, etc.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// NodeType
// ---------------------------------------------------------------------------

/// The semantic category of an asset in the topology.
///
/// Use `Custom(String)` for entities that do not fit the predefined categories.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    /// An application service (microservice, API server, etc.)
    Service,
    /// A data store (relational DB, NoSQL, cache, etc.)
    Database,
    /// A browser-side / UI application layer
    Frontend,
    /// A server-side application layer
    Backend,
    /// A human or automated actor with assigned permissions
    UserRole,
    /// Vault, KMS, SSM Parameter Store, or similar credential storage
    SecretStore,
    /// An IoT or edge device
    IoTDevice,
    /// API Gateway, reverse proxy, or load balancer
    ApiGateway,
    /// Serverless function (Lambda, Cloud Function, Azure Function)
    CloudFunction,
    /// Any entity that does not match the above categories
    Custom(String),
}

impl std::fmt::Display for NodeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Service => write!(f, "Service"),
            Self::Database => write!(f, "Database"),
            Self::Frontend => write!(f, "Frontend"),
            Self::Backend => write!(f, "Backend"),
            Self::UserRole => write!(f, "UserRole"),
            Self::SecretStore => write!(f, "SecretStore"),
            Self::IoTDevice => write!(f, "IoTDevice"),
            Self::ApiGateway => write!(f, "ApiGateway"),
            Self::CloudFunction => write!(f, "CloudFunction"),
            Self::Custom(s) => write!(f, "Custom({})", s),
        }
    }
}

// ---------------------------------------------------------------------------
// NodeData
// ---------------------------------------------------------------------------

/// All data associated with a single topology node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeData {
    /// Stable identifier used in edge references and CLI output.
    pub id: String,

    /// Human-readable label.
    pub name: String,

    /// Semantic category of this asset.
    pub node_type: NodeType,

    /// How critical this asset is to the business (0.0 = not critical, 1.0 = most critical).
    /// Used to weight the resilience score.
    #[serde(default = "default_criticality")]
    pub criticality: f64,

    /// Initial compromise probability **before** propagation (0.0–1.0).
    /// Represents the baseline likelihood that an attacker can compromise this
    /// node directly (e.g. via a known CVE or exposed interface).
    #[serde(default)]
    pub compromise_probability: f64,

    /// Arbitrary metadata key-value pairs.
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
}

fn default_criticality() -> f64 {
    0.5
}

impl NodeData {
    /// Construct a minimal `NodeData` with sensible defaults.
    pub fn new(id: impl Into<String>, name: impl Into<String>, node_type: NodeType) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            node_type,
            criticality: 0.5,
            compromise_probability: 0.0,
            metadata: HashMap::new(),
        }
    }

    /// Returns `true` if this node is considered a high-value target
    /// (criticality >= 0.8).
    pub fn is_high_value(&self) -> bool {
        self.criticality >= 0.8
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_data_defaults() {
        let n = NodeData::new("svc-1", "Auth Service", NodeType::Service);
        assert_eq!(n.id, "svc-1");
        assert_eq!(n.criticality, 0.5);
        assert_eq!(n.compromise_probability, 0.0);
        assert!(n.metadata.is_empty());
    }

    #[test]
    fn high_value_threshold() {
        let mut n = NodeData::new("db-1", "User DB", NodeType::Database);
        n.criticality = 0.9;
        assert!(n.is_high_value());
        n.criticality = 0.7;
        assert!(!n.is_high_value());
    }

    #[test]
    fn custom_node_type_display() {
        let t = NodeType::Custom("HardwareHSM".to_string());
        assert_eq!(format!("{}", t), "Custom(HardwareHSM)");
    }

    #[test]
    fn node_data_roundtrip_json() {
        let n = NodeData::new("gw-1", "API Gateway", NodeType::ApiGateway);
        let json = serde_json::to_string(&n).expect("serialize");
        let back: NodeData = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.id, n.id);
        assert_eq!(back.node_type, n.node_type);
    }
}
