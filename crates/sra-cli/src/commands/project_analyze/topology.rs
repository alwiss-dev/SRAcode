use std::path::Path;
use anyhow::Result;
use serde_json::json;
use sra_core::graph::{
    builder::TopologyGraph,
    edge::{EdgeData, EdgeType},
    node::{NodeData, NodeType},
};
use super::discovery::Discovery;

pub fn build_topology(project_path: &Path, d: &Discovery) -> Result<TopologyGraph> {
    let mut g = TopologyGraph::empty();

    g.metadata.insert(
        "project_path".to_string(),
        json!(project_path.display().to_string()),
    );
    g.metadata
        .insert("files_scanned".to_string(), json!(d.files_scanned));
    g.metadata
        .insert("policy_files".to_string(), json!(d.policy_files));

    let mut attacker = NodeData::new("external-attacker", "External Attacker", NodeType::UserRole);
    attacker.compromise_probability = 1.0;
    attacker.criticality = 0.1;
    g.add_node(attacker);

    if d.has_frontend {
        let mut fe = NodeData::new("frontend", "Frontend Application", NodeType::Frontend);
        fe.criticality = 0.4;
        g.add_node(fe);
        g.add_edge(
            "external-attacker",
            "frontend",
            EdgeData::new(EdgeType::Access, 0.75).with_description("Public web entry"),
        )?;
    }

    let mut backend_ids = Vec::new();

    if d.has_node_backend {
        let mut n = NodeData::new("node-backend", "Node.js Backend", NodeType::Backend);
        n.criticality = 0.7;
        g.add_node(n);
        backend_ids.push("node-backend".to_string());
    }
    if d.has_python_backend {
        let mut n = NodeData::new("python-backend", "Python Backend", NodeType::Backend);
        n.criticality = 0.72;
        g.add_node(n);
        backend_ids.push("python-backend".to_string());
    }
    if d.has_rust_backend {
        let mut n = NodeData::new("rust-backend", "Rust Backend", NodeType::Backend);
        n.criticality = 0.75;
        g.add_node(n);
        backend_ids.push("rust-backend".to_string());
    }
    if d.has_go_backend {
        let mut n = NodeData::new("go-backend", "Go Backend", NodeType::Backend);
        n.criticality = 0.73;
        g.add_node(n);
        backend_ids.push("go-backend".to_string());
    }
    if d.has_java_backend {
        let mut n = NodeData::new("java-backend", "Java/Kotlin Backend", NodeType::Backend);
        n.criticality = 0.78;
        g.add_node(n);
        backend_ids.push("java-backend".to_string());
    }
    if d.has_csharp_backend {
        let mut n = NodeData::new("csharp-backend", ".NET Backend", NodeType::Backend);
        n.criticality = 0.78;
        g.add_node(n);
        backend_ids.push("csharp-backend".to_string());
    }
    if d.has_php_backend {
        let mut n = NodeData::new("php-backend", "PHP Backend", NodeType::Backend);
        n.criticality = 0.65;
        g.add_node(n);
        backend_ids.push("php-backend".to_string());
    }
    if d.has_ruby_backend {
        let mut n = NodeData::new("ruby-backend", "Ruby Backend", NodeType::Backend);
        n.criticality = 0.68;
        g.add_node(n);
        backend_ids.push("ruby-backend".to_string());
    }
    if d.has_cloud_hint {
        let mut f = NodeData::new("cloud-function", "Cloud Function", NodeType::CloudFunction);
        f.criticality = 0.65;
        g.add_node(f);
        backend_ids.push("cloud-function".to_string());
    }

    if backend_ids.is_empty() {
        let mut n = NodeData::new("app-backend", "Application Backend", NodeType::Backend);
        n.criticality = 0.7;
        g.add_node(n);
        backend_ids.push("app-backend".to_string());
    }

    let use_gateway = d.has_api_gateway_hint || backend_ids.len() > 1;
    if use_gateway {
        let mut gw = NodeData::new("api-gateway", "API Gateway", NodeType::ApiGateway);
        gw.criticality = 0.6;
        g.add_node(gw);

        if d.has_frontend {
            g.add_edge(
                "frontend",
                "api-gateway",
                EdgeData::new(EdgeType::Communicate, 0.8),
            )?;
        } else {
            g.add_edge(
                "external-attacker",
                "api-gateway",
                EdgeData::new(EdgeType::Access, 0.7),
            )?;
        }

        for b in &backend_ids {
            g.add_edge("api-gateway", b, EdgeData::new(EdgeType::Access, 0.65))?;
        }
    } else {
        for b in &backend_ids {
            if d.has_frontend {
                g.add_edge("frontend", b, EdgeData::new(EdgeType::Communicate, 0.7))?;
            } else {
                g.add_edge(
                    "external-attacker",
                    b,
                    EdgeData::new(EdgeType::Access, 0.55),
                )?;
            }
        }
    }

    for db in &d.db_kinds {
        let (id, name, crit, weight) = match db.as_str() {
            "postgres" => ("db-postgres", "PostgreSQL", 0.95, 0.8),
            "mysql" => ("db-mysql", "MySQL", 0.92, 0.78),
            "mongodb" => ("db-mongodb", "MongoDB", 0.85, 0.7),
            "dynamodb" => ("db-dynamodb", "DynamoDB", 0.9, 0.74),
            "sqlite" => ("db-sqlite", "SQLite", 0.6, 0.62),
            "mariadb" => ("db-mariadb", "MariaDB", 0.92, 0.78),
            "oracle" | "sqlserver" => ("db-enterprise", "Enterprise DB", 0.98, 0.65),
            _ => ("db-generic", "Database", 0.8, 0.7),
        };

        let mut node = NodeData::new(id, name, NodeType::Database);
        node.criticality = crit;
        g.add_node(node);

        for b in &backend_ids {
            g.add_edge(b, id, EdgeData::new(EdgeType::ReadWrite, weight))?;
        }
    }

    for cache in &d.cache_kinds {
        let name = if cache == "redis" {
            "Redis Cache"
        } else {
            "Memcached"
        };
        let cache_id = format!("cache-{}", cache);
        let mut node = NodeData::new(&cache_id, name, NodeType::Database);
        node.criticality = 0.55;
        g.add_node(node);
        for b in &backend_ids {
            g.add_edge(b, &cache_id, EdgeData::new(EdgeType::ReadWrite, 0.65))?;
        }
    }

    if d.has_message_broker {
        let mut mb = NodeData::new(
            "message-broker",
            "Message Broker (Kafka/RabbitMQ)",
            NodeType::Custom("MessageBroker".to_string()),
        );
        mb.criticality = 0.85;
        g.add_node(mb);
        for b in &backend_ids {
            g.add_edge(
                b,
                "message-broker",
                EdgeData::new(EdgeType::Communicate, 0.75).bidirectional(),
            )?;
        }
    }

    if d.has_cicd_hint {
        let mut cicd = NodeData::new(
            "cicd-pipeline",
            "CI/CD Pipeline",
            NodeType::Custom("CICD".to_string()),
        );
        cicd.criticality = 0.95;
        cicd.compromise_probability = 0.1; // Supply chain attack surface start point
        g.add_node(cicd);

        // A compromise in CI/CD gives Control access to backends
        for b in &backend_ids {
            g.add_edge("cicd-pipeline", b, EdgeData::new(EdgeType::Control, 0.9))?;
        }
        if d.has_frontend {
            g.add_edge(
                "cicd-pipeline",
                "frontend",
                EdgeData::new(EdgeType::Control, 0.85),
            )?;
        }
        if d.has_cloud_hint || d.has_k8s_hint || d.has_terraform_hint {
            g.add_edge(
                "cicd-pipeline",
                "api-gateway",
                EdgeData::new(EdgeType::Control, 0.9),
            )?;
        }
    }

    if d.has_secret_hint {
        let mut s = NodeData::new("secret-store", "Secret Store", NodeType::SecretStore);
        s.criticality = 1.0;
        g.add_node(s);
        for b in &backend_ids {
            g.add_edge(b, "secret-store", EdgeData::new(EdgeType::ReadWrite, 0.45))?;
        }
        if d.has_cicd_hint {
            // CI/CD also accesses the secret store
            g.add_edge(
                "cicd-pipeline",
                "secret-store",
                EdgeData::new(EdgeType::ReadWrite, 0.6),
            )?;
        }
    }

    if d.has_k8s_hint || d.has_terraform_hint {
        let mut infra = NodeData::new(
            "cloud-infra",
            "Cloud Infrastructure (K8s/Terraform)",
            NodeType::Custom("Infrastructure".to_string()),
        );
        infra.criticality = 0.9;
        g.add_node(infra);

        if d.has_cicd_hint {
            g.add_edge(
                "cicd-pipeline",
                "cloud-infra",
                EdgeData::new(EdgeType::Control, 0.95),
            )?;
        }
        // Infrastructure controls the backends and databases
        for b in &backend_ids {
            g.add_edge("cloud-infra", b, EdgeData::new(EdgeType::Control, 0.8))?;
        }
    }

    if !d.policy_files.is_empty() {
        let mut iam = NodeData::new("iam-policies", "IAM/Policy Layer", NodeType::UserRole);
        iam.criticality = 0.85;
        g.add_node(iam);
        for b in &backend_ids {
            g.add_edge(b, "iam-policies", EdgeData::new(EdgeType::Trust, 0.4))?;
        }
    }

    Ok(g)
}
