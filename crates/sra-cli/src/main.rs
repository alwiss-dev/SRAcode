//! Security Resilience Analyzer — CLI entry point.
//!
//! # Usage
//! ```
//! sra analyze  --input <topology.json|yaml>  [--output <file>] [--format json|yaml|pretty]
//! sra score    --input <topology.json|yaml>  [--entry <node-id>...]
//! sra paths    --input <topology.json|yaml>  --from <node-id> --to <node-id>
//! sra ai-analyze --input <topology.json|yaml> [--model <ollama-model>] [--ai-script <path>]
//! sra what-if  --report <report.json> --scenario <"..."> [--language auto|tr|en]
//! sra explain  --report <report.json> [--path <key>] [--language auto|tr|en]
//! sra policy-audit --policy <policy.json> [--language auto|tr|en]
//! ```

mod commands;
mod config;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::{fmt, EnvFilter};

// ---------------------------------------------------------------------------
// CLI definition
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name = "sra",
    about = "Security Resilience Analyzer — attack-graph analysis & scoring",
    version,
    long_about = None,
)]
struct Cli {
    /// Increase verbosity (use -v, -vv for debug/trace)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Path to the TOML configuration file.
    /// Overrides are applied in priority order: CLI flags > SRA_* env vars > config file > defaults.
    #[arg(long, global = true, env = "SRA_CONFIG", default_value = "config/default.toml")]
    config: std::path::PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run a full analysis: propagation, scoring, lateral movement, attack paths.
    Analyze(commands::analyze::AnalyzeArgs),

    /// Compute and print only the Security Resilience Score.
    Score(commands::score::ScoreArgs),

    /// Enumerate attack paths between two nodes.
    Paths(commands::paths::PathsArgs),

    /// Run the full analysis, then invoke the Python AI agent for interpretation.
    AiAnalyze(commands::ai_analyze::AiAnalyzeArgs),

    /// Analyze a real project folder end-to-end and finish with Ollama AI output.
    ProjectAnalyze(commands::project_analyze::ProjectAnalyzeArgs),

    /// Simulate a what-if security scenario against a saved SRA report.
    WhatIf(commands::whatif::WhatIfArgs),

    /// Generate natural-language explanations for attack paths in a saved report.
    Explain(commands::explain::ExplainArgs),

    /// Audit an IAM / trust policy file for security misconfigurations.
    PolicyAudit(commands::policy_audit::PolicyAuditArgs),
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn main() -> Result<()> {
    // --- Config pre-loading (before full Clap parse) -----------------------
    // Scan raw args for --config, load the file, and bridge values into env
    // vars so that Clap's #[arg(env = "...")] annotations pick them up.
    let config_path = config::pre_scan_config_path();
    let sra_config = config::load_config(&config_path);
    sra_config.apply_to_env();
    // -----------------------------------------------------------------------

    let cli = Cli::parse();

    // Initialise tracing based on verbosity flag.
    let filter = match cli.verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    fmt()
        .with_env_filter(EnvFilter::new(filter))
        .with_writer(std::io::stderr)
        .init();

    match cli.command {
        Commands::Analyze(args) => commands::analyze::run(args),
        Commands::Score(args) => commands::score::run(args),
        Commands::Paths(args) => commands::paths::run(args),
        Commands::AiAnalyze(args) => commands::ai_analyze::run(args),
        Commands::ProjectAnalyze(args) => commands::project_analyze::run(args),
        Commands::WhatIf(args) => commands::whatif::run(args),
        Commands::Explain(args) => commands::explain::run(args),
        Commands::PolicyAudit(args) => commands::policy_audit::run(args),
    }
}
