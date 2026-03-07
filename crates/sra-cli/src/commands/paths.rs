//! `sra paths` — enumerate attack paths between two nodes.

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;

use sra_core::engine::path_finder::{find_all_paths, find_shortest_path};

use crate::commands::shared::{load_topology, OutputFormat};

#[derive(Args, Debug)]
pub struct PathsArgs {
    /// Path to the topology JSON or YAML file.
    #[arg(short, long)]
    pub input: PathBuf,

    /// Source node id.
    #[arg(long)]
    pub from: String,

    /// Target node id.
    #[arg(long)]
    pub to: String,

    /// Maximum number of paths to display.
    #[arg(long, default_value = "10")]
    pub limit: usize,

    /// Output format.
    #[arg(short, long, default_value = "pretty")]
    pub format: OutputFormat,
}

pub fn run(args: PathsArgs) -> Result<()> {
    let (graph, _) = load_topology(&args.input)?;

    let mut paths = find_all_paths(&graph, &args.from, &args.to, Some(args.limit))?;

    // Sort highest-probability first.
    paths.sort_by(|a, b| {
        b.path_probability
            .partial_cmp(&a.path_probability)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    paths.truncate(args.limit);

    let shortest = find_shortest_path(&graph, &args.from, &args.to)?;

    match args.format {
        // Mermaid / Markdown only apply to full `analyze` reports; fall through
        // to JSON for sub-commands that lack a complete AnalysisReport.
        OutputFormat::Json | OutputFormat::Mermaid | OutputFormat::Markdown => {
            let summaries: Vec<_> = paths
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "nodes": p.nodes,
                        "path_probability": p.path_probability,
                        "hop_count": p.hop_count(),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&summaries)?);
        }
        OutputFormat::Yaml => {
            for (i, p) in paths.iter().enumerate() {
                println!("path_{}: # hops={}, p={:.3}", i, p.hop_count(), p.path_probability);
                println!("  route: {}", p.nodes.join(" → "));
            }
        }
        OutputFormat::Pretty => {
            println!();
            println!("  Attack Paths: {} → {}", args.from, args.to);
            println!("  ─────────────────────────────────────────────────");

            if paths.is_empty() {
                println!("  No path found.");
            } else {
                for (i, p) in paths.iter().enumerate() {
                    println!(
                        "  [{}]  p={:.4}  hops={}  {}",
                        i + 1,
                        p.path_probability,
                        p.hop_count(),
                        p.nodes.join(" → ")
                    );
                }
                println!();
                if let Some(best) = &shortest {
                    println!(
                        "  Highest-probability path: p={:.4}  {}",
                        best.path_probability,
                        best.nodes.join(" → ")
                    );
                }
            }
            println!();
        }
    }

    Ok(())
}
