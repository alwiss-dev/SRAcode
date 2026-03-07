//! `sra score` — print only the Security Resilience Score.

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;

use sra_core::{
    engine::{lateral_movement::analyze_lateral_movement, propagation::propagate_risk},
    scoring::resilience::calculate,
};

use crate::commands::shared::{load_topology, OutputFormat};

#[derive(Args, Debug)]
pub struct ScoreArgs {
    /// Path to the topology JSON or YAML file.
    #[arg(short, long)]
    pub input: PathBuf,

    /// Entry node ids (comma separated). Defaults to nodes with non-zero baseline.
    #[arg(short, long, value_delimiter = ',')]
    pub entry: Vec<String>,

    /// Output format.
    #[arg(short, long, default_value = "pretty")]
    pub format: OutputFormat,
}

pub fn run(args: ScoreArgs) -> Result<()> {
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

    let propagation = propagate_risk(&graph, &entry_refs)?;
    let lateral = analyze_lateral_movement(&graph, None);
    let score = calculate(&graph, &propagation, &lateral);

    match args.format {
        // Mermaid / Markdown only apply to full `analyze` reports; fall through
        // to JSON for sub-commands that lack a complete AnalysisReport.
        OutputFormat::Json | OutputFormat::Mermaid | OutputFormat::Markdown => {
            println!("{}", serde_json::to_string_pretty(&score)?);
        }
        OutputFormat::Yaml => {
            println!("{}", serde_yaml::to_string(&score)?);
        }
        OutputFormat::Pretty => {
            println!();
            println!("  Security Resilience Score");
            println!("  ─────────────────────────────────────────");
            println!("  Overall             : {:.2} / 100", score.overall);
            println!("  Risk Tier           : {}", score.risk_tier);
            println!("  Attack Surface      : {:.1}%", score.attack_surface_score);
            println!("  Critical Asset Exp. : {:.1}%", score.critical_asset_exposure);
            println!("  Lateral Movement    : {:.1}%", score.lateral_movement_score);
            println!("  Entry Nodes         : {}", entry_ids.join(", "));
            println!();
        }
    }

    Ok(())
}
