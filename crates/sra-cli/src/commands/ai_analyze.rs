//! `sra ai-analyze` — invoke the Python AI agent after the core analysis.
//!
//! Workflow:
//! 1. Run the full Rust analysis pipeline.
//! 2. Serialise the report to JSON and write it to a temp file.
//! 3. Spawn the Python AI agent script, passing the report path via stdin or
//!    as an argument.
//! 4. Stream the agent's output directly to stdout.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::collections::HashMap;

use anyhow::{Context, Result};
use clap::Args;

use sra_core::{
    engine::{
        lateral_movement::analyze_lateral_movement,
        path_finder::find_all_paths,
        propagation::propagate_risk,
    },
    output::{report::AttackPathSummary, AnalysisReport},
    scoring::resilience::calculate,
};

use crate::commands::shared::load_topology;

// ---------------------------------------------------------------------------
// Args
// ---------------------------------------------------------------------------

#[derive(Args, Debug)]
pub struct AiAnalyzeArgs {
    /// Path to the topology JSON or YAML file.
    #[arg(short, long)]
    pub input: PathBuf,

    /// Entry node ids (comma separated). Defaults to nodes with non-zero baseline.
    #[arg(short, long, value_delimiter = ',')]
    pub entry: Vec<String>,

    /// Ollama model name to use for AI analysis.
    #[arg(long, default_value = "llama3.2", env = "SRA_MODEL")]
    pub model: String,

    /// Ollama server base URL.
    #[arg(long, default_value = "http://localhost:11434", env = "SRA_OLLAMA_URL")]
    pub ollama_url: String,

    /// Path to the Python AI agent script.
    #[arg(long, default_value = "ai/agent.py")]
    pub ai_script: PathBuf,

    /// Python interpreter to use.
    #[arg(long, default_value = "python")]
    pub python: String,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub fn run(args: AiAnalyzeArgs) -> Result<()> {
    let (graph, _) = load_topology(&args.input)?;

    let entry_ids: Vec<String> = if args.entry.is_empty() {
        graph
            .nodes()
            .filter(|n| n.compromise_probability > 0.0)
            .map(|n| n.id.clone())
            .collect()
    } else {
        args.entry.clone()
    };
    let entry_refs: Vec<&str> = entry_ids.iter().map(|s| s.as_str()).collect();

    // Full pipeline.
    let propagation = propagate_risk(&graph, &entry_refs)?;
    let probs_map: std::collections::HashMap<String, f64> = propagation
        .node_risks
        .iter()
        .map(|r| (r.node_id.clone(), r.compromise_prob))
        .collect();
    let lateral = analyze_lateral_movement(&graph, Some(&probs_map));
    let score = calculate(&graph, &propagation, &lateral);

    // Enumerate paths to high-value targets.
    let mut attack_paths: HashMap<String, Vec<AttackPathSummary>> = HashMap::new();
    let hvt: Vec<String> = graph
        .nodes()
        .filter(|n| n.is_high_value())
        .map(|n| n.id.clone())
        .collect();
    for entry in &entry_ids {
        for target in &hvt {
            if entry == target { continue; }
            let mut paths = find_all_paths(&graph, entry, target, Some(5))?;
            paths.sort_by(|a, b| b.path_probability.partial_cmp(&a.path_probability).unwrap_or(std::cmp::Ordering::Equal));
            paths.truncate(5);
            if !paths.is_empty() {
                let key = format!("{}→{}", entry, target);
                attack_paths.insert(key, paths.iter().map(AttackPathSummary::from).collect());
            }
        }
    }

    let mut report = AnalysisReport {
        generated_at: "now".to_string(),
        topology_metadata: graph.metadata.clone(),
        propagation,
        score,
        lateral_movement: lateral,
        attack_paths,
        entry_nodes: entry_ids.clone(),
        mermaid_graph: None,
    };
    report.mermaid_graph = Some(report.to_mermaid());

    let json = report.to_json_pretty()?;

    // ---- Check Python AI script exists ----
    if !args.ai_script.exists() {
        eprintln!("Warning: AI script '{}' not found.", args.ai_script.display());
        eprintln!("Run 'pip install -r ai/requirements.txt' and retry.");
        eprintln!("Printing raw report to stdout instead:\n");
        report.print_summary();
        return Ok(());
    }

    // ---- Spawn Python agent ----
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
        .with_context(|| {
            format!(
                "Failed to spawn Python interpreter '{}'. Is Python installed?",
                args.python
            )
        })?;

    // Send the JSON report over stdin.
    if let Some(stdin) = child.stdin.take() {
        let mut stdin = stdin;
        stdin
            .write_all(json.as_bytes())
            .context("Failed to write JSON report to agent stdin")?;
        // stdin is dropped here, signalling EOF to the Python side.
    }

    let status = child.wait().context("Python agent process did not finish")?;
    if !status.success() {
        anyhow::bail!("Python AI agent exited with status: {}", status);
    }

    Ok(())
}
