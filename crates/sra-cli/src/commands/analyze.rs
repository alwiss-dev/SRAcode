//! `sra analyze` — full pipeline command.

use std::collections::HashMap;
use std::path::PathBuf;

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

use crate::commands::shared::{infer_format_from_path, load_topology, OutputFormat};

// ---------------------------------------------------------------------------
// Args
// ---------------------------------------------------------------------------

#[derive(Args, Debug)]
pub struct AnalyzeArgs {
    /// Path to the topology JSON or YAML file.
    #[arg(short, long)]
    pub input: PathBuf,

    /// Entry node ids (comma or space separated). If omitted, all nodes with
    /// `compromise_probability > 0` are used as entry points.
    #[arg(short, long, value_delimiter = ',')]
    pub entry: Vec<String>,

    /// Output destination file. Defaults to stdout.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Output format.
    #[arg(short, long, default_value = "pretty")]
    pub format: OutputFormat,

    /// Maximum number of attack paths to enumerate per source→target pair.
    /// Set to 0 to disable path enumeration.
    #[arg(long, default_value = "20")]
    pub max_paths: usize,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub fn run(args: AnalyzeArgs) -> Result<()> {
    let (graph, _) = load_topology(&args.input)?;

    // Resolve entry nodes.
    let entry_ids: Vec<String> = if args.entry.is_empty() {
        // Auto-detect: nodes with non-zero baseline compromise probability.
        graph
            .nodes()
            .filter(|n| n.compromise_probability > 0.0)
            .map(|n| n.id.clone())
            .collect()
    } else {
        args.entry.clone()
    };

    let entry_refs: Vec<&str> = entry_ids.iter().map(|s| s.as_str()).collect();

    // Run pipeline.
    let propagation = propagate_risk(&graph, &entry_refs)?;
    let probs_map: std::collections::HashMap<String, f64> = propagation
        .node_risks
        .iter()
        .map(|r| (r.node_id.clone(), r.compromise_prob))
        .collect();
    let lateral = analyze_lateral_movement(&graph, Some(&probs_map));
    let score = calculate(&graph, &propagation, &lateral);

    // Enumerate attack paths (source = each entry node, target = each high-value node).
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
                    let key = format!("{}→{}", entry, target);
                    attack_paths.insert(
                        key,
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

    // Resolve the effective output format (auto-detect from file extension
    // when the user has not supplied an explicit --format).
    let effective_format = match &args.output {
        Some(path) => infer_format_from_path(path, args.format),
        None => args.format,
    };

    // Render to string.
    let output_text = match effective_format {
        OutputFormat::Json => report.to_json_pretty()?,
        OutputFormat::Yaml => report.to_yaml()?,
        OutputFormat::Mermaid => report.to_mermaid(),
        OutputFormat::Markdown => report.to_markdown(),
        OutputFormat::Pretty => {
            report.print_summary();
            return Ok(());
        }
    };

    // Write output.
    match &args.output {
        Some(path) => {
            ensure_parent_dir(path)?;
            std::fs::write(path, &output_text)
                .with_context(|| format!("Failed to write output file: {}", path.display()))?;
        }
        None => println!("{}", output_text),
    }

    Ok(())
}

fn ensure_parent_dir(path: &PathBuf) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create output directory: {}", parent.display()))?;
        }
    }
    Ok(())
}

fn chrono_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Very lightweight ISO-like timestamp without pulling in chrono.
    let (y, mo, d, h, mi, s) = epoch_to_parts(secs);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, h, mi, s)
}

fn epoch_to_parts(mut s: u64) -> (u64, u64, u64, u64, u64, u64) {
    let sec = s % 60; s /= 60;
    let min = s % 60; s /= 60;
    let hour = s % 24; s /= 24;
    let mut year = 1970u64;
    loop {
        let days_in_year = if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) { 366 } else { 365 };
        if s < days_in_year { break; }
        s -= days_in_year;
        year += 1;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [31u64,if leap{29}else{28},31,30,31,30,31,31,30,31,30,31];
    let mut month = 1u64;
    for &md in &month_days {
        if s < md { break; }
        s -= md;
        month += 1;
    }
    (year, month, s + 1, hour, min, sec)
}
