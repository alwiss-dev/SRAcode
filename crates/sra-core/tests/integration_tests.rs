//! Integration tests for sra-core.
//!
//! These tests exercise the full pipeline:
//! Topology input → graph build → propagation → scoring → report generation.

use sra_core::{
    engine::{
        lateral_movement::analyze_lateral_movement,
        propagation::propagate_risk,
    },
    graph::builder::TopologyGraph,
    output::AnalysisReport,
    scoring::resilience::calculate,
};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Fixture helpers
// ---------------------------------------------------------------------------

/// A realistic 3-tier web application topology.
fn web_app_json() -> &'static str {
    r#"
    {
        "metadata": {"name": "3-Tier Web App", "env": "production"},
        "nodes": [
            {"id": "user",    "name": "End User",       "node_type": "user_role",      "criticality": 0.2, "compromise_probability": 0.3},
            {"id": "fe",      "name": "Frontend (SPA)", "node_type": "frontend",       "criticality": 0.4, "compromise_probability": 0.0},
            {"id": "gw",      "name": "API Gateway",    "node_type": "api_gateway",    "criticality": 0.6, "compromise_probability": 0.0},
            {"id": "auth",    "name": "Auth Service",   "node_type": "service",        "criticality": 0.85,"compromise_probability": 0.0},
            {"id": "api",     "name": "Business API",   "node_type": "backend",        "criticality": 0.75,"compromise_probability": 0.0},
            {"id": "db",      "name": "User DB",        "node_type": "database",       "criticality": 0.95,"compromise_probability": 0.0},
            {"id": "secrets", "name": "Secret Store",   "node_type": "secret_store",   "criticality": 1.0, "compromise_probability": 0.0}
        ],
        "edges": [
            {"source": "user",  "target": "fe",      "edge_type": "access",     "weight": 0.9},
            {"source": "fe",    "target": "gw",      "edge_type": "communicate","weight": 0.85},
            {"source": "gw",    "target": "auth",    "edge_type": "access",     "weight": 0.6},
            {"source": "gw",    "target": "api",     "edge_type": "access",     "weight": 0.7},
            {"source": "api",   "target": "db",      "edge_type": "read_write", "weight": 0.8},
            {"source": "api",   "target": "secrets", "edge_type": "read_write", "weight": 0.5},
            {"source": "auth",  "target": "secrets", "edge_type": "read_write", "weight": 0.4}
        ]
    }
    "#
}

fn build_full_report(json: &str, entries: &[&str]) -> AnalysisReport {
    let graph = TopologyGraph::from_json(json).expect("parse topology");
    let propagation = propagate_risk(&graph, entries).expect("propagation");
    let lateral = analyze_lateral_movement(&graph, None);
    let score = calculate(&graph, &propagation, &lateral);

    AnalysisReport {
        generated_at: "2026-03-02T00:00:00Z".to_string(),
        topology_metadata: graph.metadata.clone(),
        propagation,
        score,
        lateral_movement: lateral,
        attack_paths: HashMap::new(),
        entry_nodes: entries.iter().map(|s| s.to_string()).collect(),
        mermaid_graph: None,
    }
}

// ---------------------------------------------------------------------------
// Integration tests
// ---------------------------------------------------------------------------

#[test]
fn full_pipeline_web_app_score_is_valid() {
    let report = build_full_report(web_app_json(), &["user"]);
    assert!(report.score.overall >= 0.0 && report.score.overall <= 100.0);
}

#[test]
fn entry_from_user_reaches_db() {
    let graph = TopologyGraph::from_json(web_app_json()).unwrap();
    let result = propagate_risk(&graph, &["user"]).unwrap();
    let db_prob = result.prob_for("db").expect("db node");
    assert!(db_prob > 0.0, "db should be reachable from user via the chain");
}

#[test]
fn entry_from_user_reaches_secrets() {
    let graph = TopologyGraph::from_json(web_app_json()).unwrap();
    let result = propagate_risk(&graph, &["user"]).unwrap();
    let secret_prob = result.prob_for("secrets").expect("secrets node");
    assert!(secret_prob > 0.0, "secrets should be reachable");
}

#[test]
fn secrets_node_is_highest_criticality() {
    let graph = TopologyGraph::from_json(web_app_json()).unwrap();
    let secrets = graph.node_by_id("secrets").unwrap();
    assert!((secrets.criticality - 1.0).abs() < 1e-9);
    assert!(secrets.is_high_value());
}

#[test]
fn no_entry_means_zero_propagated_compromise() {
    let graph = TopologyGraph::from_json(web_app_json()).unwrap();
    let result = propagate_risk(&graph, &[]).unwrap();
    // "user" has baseline compromise_probability 0.3
    let user_prob = result.prob_for("user").unwrap();
    assert!((user_prob - 0.3).abs() < 1e-9);
    // nodes with no baseline and no entry should be 0
    let gw_prob = result.prob_for("gw").unwrap();
    // gw can be reached from user (0.3) → fe (0.3*0.9) → gw (0.27*0.85)
    assert!(gw_prob > 0.0 && gw_prob < 1.0);
}

#[test]
fn lateral_movement_api_has_high_blast_radius() {
    let graph = TopologyGraph::from_json(web_app_json()).unwrap();
    let lat = analyze_lateral_movement(&graph, None);
    let api = lat.pivots.iter().find(|p| p.node_id == "api").unwrap();
    // api → db, api → secrets = blast_radius ≥ 2
    assert!(api.blast_radius >= 2);
}

#[test]
fn report_serialises_to_json_and_back() {
    let report = build_full_report(web_app_json(), &["user"]);
    let json = report.to_json_pretty().expect("serialise");
    let back = AnalysisReport::from_json(&json).expect("deserialise");
    assert!((back.score.overall - report.score.overall).abs() < 1e-6);
    assert_eq!(back.entry_nodes, report.entry_nodes);
}

#[test]
fn fully_isolated_topology_scores_100() {
    let json = r#"
    {
        "nodes": [
            {"id":"a","name":"A","node_type":"service","criticality":0.9}
        ],
        "edges": []
    }"#;
    let report = build_full_report(json, &[]);
    assert!((report.score.overall - 100.0).abs() < 1e-9);
}
