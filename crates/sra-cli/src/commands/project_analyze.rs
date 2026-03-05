//! `sra project-analyze` — full project-level pipeline.
//!
//! Flow:
//! 1) Scan a real project directory and infer a topology.
//! 2) Run deterministic SRA engine analysis.
//! 3) Optionally invoke Python/Ollama AI agent for final interpretation.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use clap::Args;
use serde_json::json;
use walkdir::WalkDir;

use sra_core::{
    engine::{
        lateral_movement::analyze_lateral_movement,
        path_finder::find_all_paths,
        propagation::propagate_risk,
    },
    graph::{
        builder::TopologyGraph,
        edge::{EdgeData, EdgeType},
        node::{NodeData, NodeType},
    },
    output::{report::AttackPathSummary, AnalysisReport},
    scoring::resilience::calculate,
};

#[derive(Args, Debug)]
pub struct ProjectAnalyzeArgs {
    /// Project folder to scan.
    #[arg(long, default_value = ".")]
    pub project_path: PathBuf,

    /// Ollama model for final AI interpretation.
    #[arg(long, default_value = "llama3.2", env = "SRA_MODEL")]
    pub model: String,

    /// Ollama server base URL.
    #[arg(long, default_value = "http://localhost:11434", env = "SRA_OLLAMA_URL")]
    pub ollama_url: String,

    /// Path to Python AI script.
    #[arg(long, default_value = "ai/agent.py")]
    pub ai_script: PathBuf,

    /// Python interpreter command.
    #[arg(long, default_value = "python")]
    pub python: String,

    /// Maximum paths per entry→critical pair.
    #[arg(long, default_value = "20")]
    pub max_paths: usize,

    /// Save report JSON to file.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Run deterministic engine only (skip Ollama stage).
    #[arg(long)]
    pub no_ai: bool,
}

#[derive(Debug, Default)]
struct Discovery {
    files_scanned: usize,
    has_frontend: bool,
    has_node_backend: bool,
    has_python_backend: bool,
    has_rust_backend: bool,
    has_api_gateway_hint: bool,
    has_cloud_hint: bool,
    has_secret_hint: bool,
    db_kinds: BTreeSet<String>,
    policy_files: Vec<String>,
}

pub fn run(args: ProjectAnalyzeArgs) -> Result<()> {
    let project_path = args
        .project_path
        .canonicalize()
        .with_context(|| format!("Cannot access project path: {}", args.project_path.display()))?;

    let discovery = discover_project(&project_path)?;
    let graph = build_topology(&project_path, &discovery)?;

    println!("[SRA] Project scan completed");
    println!("  Path          : {}", project_path.display());
    println!("  Files scanned : {}", discovery.files_scanned);
    println!("  Policies found: {}", discovery.policy_files.len());
    println!(
        "  Stacks        : {}{}{}{}",
        if discovery.has_frontend { "frontend " } else { "" },
        if discovery.has_node_backend { "node " } else { "" },
        if discovery.has_python_backend { "python " } else { "" },
        if discovery.has_rust_backend { "rust" } else { "" }
    );

    let entry_ids: Vec<String> = graph
        .nodes()
        .filter(|n| n.compromise_probability > 0.0)
        .map(|n| n.id.clone())
        .collect();
    let entry_refs: Vec<&str> = entry_ids.iter().map(|s| s.as_str()).collect();

    let propagation = propagate_risk(&graph, &entry_refs)?;
    let probs_map: std::collections::HashMap<String, f64> = propagation
        .node_risks
        .iter()
        .map(|r| (r.node_id.clone(), r.compromise_prob))
        .collect();
    let lateral = analyze_lateral_movement(&graph, Some(&probs_map));
    let score = calculate(&graph, &propagation, &lateral);

    let mut attack_paths: HashMap<String, Vec<AttackPathSummary>> = HashMap::new();
    if args.max_paths > 0 {
        let targets: Vec<String> = graph
            .nodes()
            .filter(|n| n.is_high_value())
            .map(|n| n.id.clone())
            .collect();

        for entry in &entry_ids {
            for target in &targets {
                if entry == target {
                    continue;
                }
                let mut paths = find_all_paths(&graph, entry, target, Some(args.max_paths))?;
                paths.sort_by(|a, b| {
                    b.path_probability
                        .partial_cmp(&a.path_probability)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
                paths.truncate(args.max_paths);
                if !paths.is_empty() {
                    attack_paths.insert(
                        format!("{}→{}", entry, target),
                        paths.iter().map(AttackPathSummary::from).collect(),
                    );
                }
            }
        }
    }

    let report = AnalysisReport {
        generated_at: chrono_now(),
        topology_metadata: graph.metadata.clone(),
        propagation,
        score,
        lateral_movement: lateral,
        attack_paths,
        entry_nodes: entry_ids,
    };

    if let Some(path) = &args.output {
        std::fs::write(path, report.to_json_pretty()?)
            .with_context(|| format!("Cannot write report file: {}", path.display()))?;
    }

    if args.no_ai {
        report.print_summary();
        return Ok(());
    }

    if !args.ai_script.exists() {
        eprintln!("[WARN] AI script not found: {}", args.ai_script.display());
        report.print_summary();
        return Ok(());
    }

    let mut child = Command::new(&args.python)
        .arg(&args.ai_script)
        .arg("--model")
        .arg(&args.model)
        .arg("--ollama-url")
        .arg(&args.ollama_url)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("Failed to start Python '{}'.", args.python))?;

    if let Some(stdin) = child.stdin.take() {
        let mut stdin = stdin;
        stdin
            .write_all(report.to_json_pretty()?.as_bytes())
            .context("Failed to send report JSON to AI agent stdin")?;
    }

    let status = child.wait().context("AI process wait failed")?;
    if !status.success() {
        anyhow::bail!("AI process exited with status: {}", status);
    }

    Ok(())
}

fn discover_project(root: &Path) -> Result<Discovery> {
    let mut d = Discovery::default();

    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e.path()))
    {
        let entry = match entry {
            Ok(v) => v,
            Err(_) => continue,
        };

        if !entry.file_type().is_file() {
            continue;
        }

        d.files_scanned += 1;
        let path = entry.path();
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();

        match file_name.as_str() {
            "package.json" => {
                d.has_node_backend = true;
                if let Ok(content) = std::fs::read_to_string(path) {
                    let lc = content.to_lowercase();
                    if lc.contains("react") || lc.contains("next") || lc.contains("vue") {
                        d.has_frontend = true;
                    }
                    if lc.contains("express") || lc.contains("nest") || lc.contains("koa") {
                        d.has_node_backend = true;
                    }
                }
            }
            "requirements.txt" | "pyproject.toml" | "poetry.lock" | "pipfile" => {
                d.has_python_backend = true;
            }
            "cargo.toml" => {
                d.has_rust_backend = true;
            }
            "docker-compose.yml" | "docker-compose.yaml" | "nginx.conf" | "traefik.yml"
            | "traefik.yaml" => {
                d.has_api_gateway_hint = true;
            }
            _ => {}
        }

        if (file_name.contains("policy")
            || file_name.contains("iam")
            || file_name.contains("rbac")
            || file_name.contains("trust"))
            && (file_name.ends_with(".json")
                || file_name.ends_with(".yaml")
                || file_name.ends_with(".yml"))
        {
            d.policy_files
                .push(path.strip_prefix(root).unwrap_or(path).display().to_string());
        }

        if should_content_scan(path) {
            if let Ok(content) = std::fs::read_to_string(path) {
                let lc = content.to_lowercase();

                if lc.contains("api gateway") || lc.contains("apigateway") || lc.contains("ingress") {
                    d.has_api_gateway_hint = true;
                }
                if lc.contains("aws_lambda") || lc.contains("cloud function") || lc.contains("serverless") {
                    d.has_cloud_hint = true;
                }
                if lc.contains("secretsmanager") || lc.contains("vault") || lc.contains("jwt_secret") || lc.contains("api_key") {
                    d.has_secret_hint = true;
                }

                for db in ["postgres", "mysql", "mongodb", "redis", "dynamodb", "sqlite"] {
                    if lc.contains(db) {
                        d.db_kinds.insert(db.to_string());
                    }
                }
            }
        }
    }

    Ok(d)
}

fn build_topology(project_path: &Path, d: &Discovery) -> Result<TopologyGraph> {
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
                g.add_edge("external-attacker", b, EdgeData::new(EdgeType::Access, 0.55))?;
            }
        }
    }

    for db in &d.db_kinds {
        let (id, name, crit, weight) = match db.as_str() {
            "postgres" => ("db-postgres", "PostgreSQL", 0.95, 0.8),
            "mysql" => ("db-mysql", "MySQL", 0.92, 0.78),
            "mongodb" => ("db-mongodb", "MongoDB", 0.85, 0.7),
            "redis" => ("db-redis", "Redis Cache", 0.55, 0.65),
            "dynamodb" => ("db-dynamodb", "DynamoDB", 0.9, 0.74),
            "sqlite" => ("db-sqlite", "SQLite", 0.6, 0.62),
            _ => ("db-generic", "Database", 0.8, 0.7),
        };

        let mut node = NodeData::new(id, name, NodeType::Database);
        node.criticality = crit;
        g.add_node(node);

        for b in &backend_ids {
            g.add_edge(b, id, EdgeData::new(EdgeType::ReadWrite, weight))?;
        }
    }

    if d.has_secret_hint {
        let mut s = NodeData::new("secret-store", "Secret Store", NodeType::SecretStore);
        s.criticality = 1.0;
        g.add_node(s);
        for b in &backend_ids {
            g.add_edge(b, "secret-store", EdgeData::new(EdgeType::ReadWrite, 0.45))?;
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

fn is_ignored_dir(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    matches!(
        name.as_str(),
        ".git" | "node_modules" | "target" | ".venv" | "venv" | "dist" | "build" | "__pycache__"
    )
}

fn should_content_scan(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();

    matches!(
        ext.as_str(),
        "json" | "yaml" | "yml" | "toml" | "env" | "txt" | "tf" | "js" | "ts" | "py" | "rs"
    )
}

fn chrono_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (y, mo, d, h, mi, s) = epoch_to_parts(secs);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, h, mi, s)
}

fn epoch_to_parts(mut s: u64) -> (u64, u64, u64, u64, u64, u64) {
    let sec = s % 60;
    s /= 60;
    let min = s % 60;
    s /= 60;
    let hour = s % 24;
    s /= 24;
    let mut year = 1970u64;
    loop {
        let days_in_year = if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
            366
        } else {
            365
        };
        if s < days_in_year {
            break;
        }
        s -= days_in_year;
        year += 1;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [31u64, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 1u64;
    for &md in &month_days {
        if s < md {
            break;
        }
        s -= md;
        month += 1;
    }
    (year, month, s + 1, hour, min, sec)
}
