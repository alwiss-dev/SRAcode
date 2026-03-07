//! `sra project-analyze` — full project-level pipeline.

pub mod discovery;
pub mod topology;
pub mod utils;

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use clap::Args;
use sra_core::{
    engine::{
        lateral_movement::analyze_lateral_movement, path_finder::find_all_paths,
        propagation::propagate_risk,
    },
    output::{report::AttackPathSummary, AnalysisReport},
    scoring::resilience::calculate,
};

use self::discovery::discover_project;
use self::topology::build_topology;
use self::utils::{chrono_now, resolve_python};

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

    /// Python interpreter command. Use "auto" to detect automatically.
    #[arg(long, default_value = "auto")]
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

pub fn run(args: ProjectAnalyzeArgs) -> Result<()> {
    let project_path = args.project_path.canonicalize().with_context(|| {
        format!(
            "Cannot access project path: {}",
            args.project_path.display()
        )
    })?;

    let discovery = discover_project(&project_path)?;
    let graph = build_topology(&project_path, &discovery)?;

    println!("[SRA] Project scan completed");
    println!("  Path          : {}", project_path.display());
    println!("  Files scanned : {}", discovery.files_scanned);
    println!("  Policies found: {}", discovery.policy_files.len());
    println!(
        "  Stacks        : {}{}{}{}{}{}{}{}{}",
        if discovery.has_frontend {
            "frontend "
        } else {
            ""
        },
        if discovery.has_node_backend {
            "node "
        } else {
            ""
        },
        if discovery.has_python_backend {
            "python "
        } else {
            ""
        },
        if discovery.has_rust_backend {
            "rust "
        } else {
            ""
        },
        if discovery.has_go_backend { "go " } else { "" },
        if discovery.has_java_backend {
            "java "
        } else {
            ""
        },
        if discovery.has_csharp_backend {
            "c#"
        } else {
            ""
        },
        if discovery.has_php_backend {
            "php "
        } else {
            ""
        },
        if discovery.has_ruby_backend {
            "ruby "
        } else {
            ""
        }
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

    let mut report = AnalysisReport {
        generated_at: chrono_now(),
        topology_metadata: graph.metadata.clone(),
        propagation,
        score,
        lateral_movement: lateral,
        attack_paths,
        entry_nodes: entry_ids,
        mermaid_graph: None,
    };
    report.mermaid_graph = Some(report.to_mermaid());

    if let Some(path) = &args.output {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("Cannot create output directory: {}", parent.display())
                })?;
            }
        }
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

    let python_cmd = if args.python == "auto" {
        resolve_python().ok_or_else(|| anyhow::anyhow!(
            "Python interpreter not found. Install Python and make sure 'python', 'python3', or 'py' is on PATH."
        ))?
    } else {
        args.python.clone()
    };

    let mut child = Command::new(&python_cmd)
        .arg(&args.ai_script)
        .arg("--model")
        .arg(&args.model)
        .arg("--ollama-url")
        .arg(&args.ollama_url)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("Failed to start Python '{}'.", python_cmd))?;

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
